//! Session hosts: provision an external isolated environment, start an inner
//! broker inside it, and tear the environment down.
//!
//! - `mxc-session` uses the MXC executor (`wxc-exec.exe`) isolation_session
//!   backend: provision -> start -> exec (stdio relay) -> stop -> deprovision.
//! - `windows-sandbox` uses the `wsb` CLI: `wsb start` with the workspace and a
//!   relay folder mapped, `wsb exec -r System` to run `lowboxd --inner
//!   --relay-dir`, and `wsb stop`.
//! - `windows-container` uses Docker Engine's Windows container support
//!   (HCS/containerd backend): `docker run` maps the workspace and launches
//!   `lowboxd --inner` over stdio, with `docker rm -f` on teardown.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use lowbox_proto::rpc::err;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use crate::broker::Broker;
use crate::profile::{NetworkMode, Profile};
use crate::relay::RelayClient;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    MxcSession,
    WindowsSandbox,
    WindowsContainer,
}

impl HostKind {
    pub fn parse(host: &str) -> Result<Option<Self>, String> {
        match host {
            "local" => Ok(None),
            "mxc-session" => Ok(Some(Self::MxcSession)),
            "windows-sandbox" => Ok(Some(Self::WindowsSandbox)),
            "windows-container" => Ok(Some(Self::WindowsContainer)),
            other => Err(format!(
                "unknown host {other:?} (expected local, mxc-session, windows-sandbox or windows-container)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::MxcSession => "mxc-session",
            Self::WindowsSandbox => "windows-sandbox",
            Self::WindowsContainer => "windows-container",
        }
    }

    /// Prefix applied to all inner IDs exposed by the outer broker.
    pub fn prefix(self) -> &'static str {
        match self {
            Self::MxcSession => "mxc_",
            Self::WindowsSandbox => "wsb_",
            Self::WindowsContainer => "ctr_",
        }
    }
}

/// Validate the host name (kept for compatibility with callers that only need
/// name validation; provisioning checks the external tool separately).
pub fn check_host(host: &str) -> Result<(), String> {
    HostKind::parse(host).map(|_| ())
}

#[derive(Debug, Clone)]
pub struct HostConfig {
    pub mxc_exec: Option<PathBuf>,
    pub wsb_exe: Option<PathBuf>,
    pub docker_exe: Option<PathBuf>,
    pub container_image: String,
    pub op_timeout_ms: u64,
    pub boot_timeout_ms: u64,
}

impl HostConfig {
    pub fn from_env() -> Self {
        let mxc_exec = std::env::var_os("LOWBOX_MXC_EXEC")
            .or_else(|| std::env::var_os("LOWBOX_WXC_EXEC"))
            .map(PathBuf::from)
            .or_else(|| find_tool(&["wxc-exec.exe", "wxc-exec", "mxc.exe", "mxc"]));
        let wsb_exe = std::env::var_os("LOWBOX_WSB")
            .map(PathBuf::from)
            .or_else(|| find_tool(&["wsb.exe", "wsb"]));
        let docker_exe = std::env::var_os("LOWBOX_DOCKER")
            .map(PathBuf::from)
            .or_else(|| find_tool(&["docker.exe", "docker"]));
        let container_image = std::env::var("LOWBOX_CONTAINER_IMAGE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "mcr.microsoft.com/windows/servercore:ltsc2025".into());
        let op_timeout_ms = std::env::var("LOWBOX_HOST_OP_TIMEOUT_MS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(120_000);
        let boot_timeout_ms = std::env::var("LOWBOX_HOST_BOOT_TIMEOUT_MS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(180_000);
        Self {
            mxc_exec,
            wsb_exe,
            docker_exe,
            container_image,
            op_timeout_ms,
            boot_timeout_ms,
        }
    }
}

fn find_tool(names: &[&str]) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        dirs.push(PathBuf::from(&local).join("Microsoft").join("WindowsApps"));
        dirs.push(PathBuf::from(local).join("lowbox").join("mxc"));
    }
    for dir in dirs {
        for name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
            if !name.contains('.') {
                let cand = dir.join(format!("{name}.exe"));
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    None
}

/// A provisioned host session with its inner broker connection.
pub struct ProvisionedHost {
    pub kind: HostKind,
    pub client: RelayClient,
    pub host_id: String,
    pub config_dir: PathBuf,
    /// Workspace path as seen inside the host.
    pub inner_workspace: String,
    /// Path of the inner broker's data directory as seen inside the host.
    pub inner_data_guest: String,
    /// Host-accessible location of the inner data directory (for keep_home).
    pub inner_data_host: PathBuf,
    pub guest_relay_dir: Option<String>,
    pub relay_host_dir: Option<PathBuf>,
    pub session_sid: Option<String>,
    pub session_user: Option<String>,
    pub data_dir: PathBuf,
    pub child: Option<Child>,
    pub mxc_exec: Option<PathBuf>,
    pub wsb_exe: Option<PathBuf>,
    pub docker_exe: Option<PathBuf>,
    op_timeout: Duration,
}

/// A stopped MXC session kept for reuse: the agent account exists, but it is
/// signed out (no utility session and no inner broker process).
pub struct StoppedHost {
    pub host_id: String,
    pub config_dir: PathBuf,
    pub inner_workspace: String,
    pub inner_data_guest: String,
    pub inner_data_host: PathBuf,
    pub session_sid: Option<String>,
    pub session_user: Option<String>,
    pub data_dir: PathBuf,
    pub mxc_exec: Option<PathBuf>,
    op_timeout: Duration,
}

impl StoppedHost {
    /// Sign out and deprovision the stopped session's account.
    pub async fn shutdown(self) {
        if let Some(exe) = &self.mxc_exec {
            if let Some(user) = &self.session_user {
                crate::users::sign_out_user(user);
            }
            deprovision_mxc_host(
                exe,
                &self.host_id,
                &self.config_dir,
                self.session_user.as_deref(),
                &self.data_dir,
                self.op_timeout,
            )
            .await;
        }
    }
}

async fn kill_child_tree(child: &mut Child) {
    let id = child.id();
    if let Some(pid) = id {
        let _ = crate::sandbox::kill_process_tree(pid);
    }
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
}

impl ProvisionedHost {
    pub fn map_inner_path_to_host(&self, guest: &str) -> Option<PathBuf> {
        match self.kind {
            HostKind::MxcSession => Some(PathBuf::from(guest)),
            HostKind::WindowsSandbox | HostKind::WindowsContainer => {
                let root = self.guest_relay_dir.as_deref()?;
                let host_root = self.relay_host_dir.as_ref()?;
                let norm_guest = guest.replace('/', "\\");
                // The local fake wsb helper runs the inner broker on the host
                // filesystem and returns a host-relative kept path directly.
                let host_prefix = host_root.to_string_lossy().replace('/', "\\");
                let host_prefix = host_prefix.trim_end_matches('\\');
                if norm_guest.len() >= host_prefix.len()
                    && norm_guest[..host_prefix.len()].eq_ignore_ascii_case(host_prefix)
                {
                    return Some(PathBuf::from(&norm_guest));
                }
                let prefix = root.trim_end_matches('\\');
                if norm_guest.len() >= prefix.len()
                    && norm_guest[..prefix.len()].eq_ignore_ascii_case(prefix)
                {
                    let rest = &norm_guest[prefix.len()..];
                    let rest = rest.trim_start_matches('\\');
                    let mut p = host_root.clone();
                    for part in rest.split('\\').filter(|p| !p.is_empty()) {
                        p.push(part);
                    }
                    Some(p)
                } else {
                    None
                }
            }
        }
    }

    /// Sign out the MXC session and stop its inner broker, keeping the account
    /// and session id for the next sandbox on the same workspace.
    pub async fn stop_for_reuse(mut self) -> StoppedHost {
        self.client.close();
        if let Some(mut child) = self.child.take() {
            tokio::time::sleep(Duration::from_millis(150)).await;
            if !matches!(child.try_wait(), Ok(Some(_))) {
                kill_child_tree(&mut child).await;
            }
        }
        if let Some(exe) = &self.mxc_exec {
            if let Err(e) = mxc_operation(
                exe,
                "stop",
                Some(&self.host_id),
                &self.config_dir,
                "stop.json",
                serde_json::json!({"version": "0.9.0-alpha"}),
                self.op_timeout,
            )
            .await
            {
                tracing::warn!(host = %self.host_id, error = %e, "mxc stop failed; signing out");
                if let Some(user) = &self.session_user {
                    crate::users::sign_out_user(user);
                }
            }
        }
        StoppedHost {
            host_id: self.host_id,
            config_dir: self.config_dir,
            inner_workspace: self.inner_workspace,
            inner_data_guest: self.inner_data_guest,
            inner_data_host: self.inner_data_host,
            session_sid: self.session_sid,
            session_user: self.session_user,
            data_dir: self.data_dir,
            mxc_exec: self.mxc_exec,
            op_timeout: self.op_timeout,
        }
    }

    /// Stop and deprovision the host environment. Consumes the provisioned
    /// handle; the caller should already have destroyed the inner sandbox.
    pub async fn shutdown(mut self) {
        self.client.close();
        match self.kind {
            HostKind::MxcSession => {
                if let Some(mut child) = self.child.take() {
                    // Closing the relay writer drops the inner broker's stdin;
                    // give it a moment, then terminate the executor/relay tree.
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    if !matches!(child.try_wait(), Ok(Some(_))) {
                        kill_child_tree(&mut child).await;
                    }
                }
                if let Some(exe) = &self.mxc_exec {
                    let cfg_dir = &self.config_dir;
                    if let Err(e) = mxc_operation(
                        exe,
                        "stop",
                        Some(&self.host_id),
                        cfg_dir,
                        "stop.json",
                        serde_json::json!({"version": "0.9.0-alpha"}),
                        self.op_timeout,
                    )
                    .await
                    {
                        tracing::warn!(host = %self.host_id, error = %e, "mxc stop failed");
                    }
                    if let Some(user) = &self.session_user {
                        crate::users::sign_out_user(user);
                    }
                    deprovision_mxc_host(
                        exe,
                        &self.host_id,
                        cfg_dir,
                        self.session_user.as_deref(),
                        &self.data_dir,
                        self.op_timeout,
                    )
                    .await;
                }
            }
            HostKind::WindowsContainer => {
                if let Some(exe) = &self.docker_exe {
                    docker_rm_force(exe, &self.host_id, self.op_timeout).await;
                }
                if let Some(mut child) = self.child.take() {
                    kill_child_tree(&mut child).await;
                }
            }
            HostKind::WindowsSandbox => {
                if let Some(mut child) = self.child.take() {
                    kill_child_tree(&mut child).await;
                }
                if let Some(exe) = &self.wsb_exe {
                    let out = tokio::time::timeout(
                        self.op_timeout,
                        Command::new(exe)
                            .args(["stop", "--id", &self.host_id, "--raw"])
                            .stdin(Stdio::null())
                            .output(),
                    )
                    .await;
                    match out {
                        Ok(Ok(o)) if o.status.success() => {}
                        Ok(Ok(o)) => tracing::warn!(
                            host = %self.host_id,
                            stdout = %String::from_utf8_lossy(&o.stdout),
                            stderr = %String::from_utf8_lossy(&o.stderr),
                            "wsb stop failed"
                        ),
                        Ok(Err(e)) => tracing::warn!(host = %self.host_id, error = %e, "wsb stop spawn failed"),
                        Err(_) => tracing::warn!(host = %self.host_id, "wsb stop timed out"),
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.config_dir);
    }
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn path_key(p: &Path) -> String {
    p.to_string_lossy().replace('/', "\\").to_ascii_lowercase()
}

/// Provision the selected session host and start its inner broker. On failure
/// the caller should clean up any journal entries created under `outer_id`.
pub async fn provision_host(
    broker: &Arc<Broker>,
    outer_id: &str,
    kind: HostKind,
    workspace: &str,
    profile: &Profile,
    lowboxd_exe: &Path,
    hook_dll: &Path,
) -> Result<ProvisionedHost, (i32, String)> {
    let config_dir = broker.data_dir.join("hosts").join(outer_id);
    if let Err(e) = std::fs::create_dir_all(&config_dir) {
        return Err((
            err::INTERNAL_ERROR,
            format!("create host config dir: {e}"),
        ));
    }
    let result = match kind {
        HostKind::MxcSession => {
            provision_mxc(
                broker,
                outer_id,
                &config_dir,
                workspace,
                lowboxd_exe,
                hook_dll,
            )
            .await
        }
        HostKind::WindowsSandbox => {
            provision_wsb(
                broker,
                &config_dir,
                workspace,
                profile,
                lowboxd_exe,
                hook_dll,
            )
            .await
        }
        HostKind::WindowsContainer => {
            provision_container(
                broker,
                outer_id,
                &config_dir,
                workspace,
                profile,
                lowboxd_exe,
                hook_dll,
            )
            .await
        }
    };
    // On failure the config dir is kept: it holds the executor's log and request
    // files, the only record of why host setup failed. On success it lives as
    // long as the host and is removed by `ProvisionedHost::shutdown`.
    result
}

// ---------------------------------------------------------------------------
// MXC isolation session

/// Runs a host tool with its output in files rather than pipes: a child it
/// starts can hold a pipe open forever, and on timeout the partial output says
/// how far it got.
async fn run_tool(
    exe: &Path,
    args: &[OsString],
    timeout: Duration,
    what: &str,
) -> Result<(bool, String, String), String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let stem = std::env::temp_dir().join(format!("lowbox-host-{}-{id}", std::process::id()));
    let out_path = stem.with_extension("out");
    let err_path = stem.with_extension("err");
    let out_file = std::fs::File::create(&out_path)
        .map_err(|e| format!("{what}: create {}: {e}", out_path.display()))?;
    let err_file = std::fs::File::create(&err_path)
        .map_err(|e| format!("{what}: create {}: {e}", err_path.display()))?;
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file))
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{what}: spawn {}: {e}", exe.display()))?;
    let pid = child.id();
    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => Some(status),
        Ok(Err(e)) => {
            let _ = std::fs::remove_file(&out_path);
            let _ = std::fs::remove_file(&err_path);
            return Err(format!("{what}: wait {}: {e}", exe.display()));
        }
        Err(_) => None,
    };
    if status.is_none() {
        if let Some(pid) = pid {
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                Command::new("taskkill")
                    .args(["/PID", &pid.to_string(), "/T", "/F"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status(),
            )
            .await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    }
    let stdout = std::fs::read_to_string(&out_path).unwrap_or_default();
    let stderr = std::fs::read_to_string(&err_path).unwrap_or_default();
    let _ = std::fs::remove_file(&out_path);
    let _ = std::fs::remove_file(&err_path);
    let Some(status) = status else {
        let partial = format!(
            "stdout={:?} stderr={:?}",
            truncate(&stdout),
            truncate(&stderr)
        );
        return Err(format!(
            "{what}: timed out after {} ms ({partial})",
            timeout.as_millis()
        ));
    };
    Ok((status.success(), stdout, stderr))
}

fn parse_envelope(stdout: &str, stderr: &str, ok: bool, what: &str) -> Result<Value, String> {
    let trimmed = stdout.trim();
    let parsed = serde_json::from_str::<Value>(trimmed).ok().or_else(|| {
        trimmed
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| l.starts_with('{'))
            .and_then(|l| serde_json::from_str::<Value>(l).ok())
    });
    let Some(value) = parsed else {
        return Err(format!(
            "{what} did not return a JSON envelope (exit_ok={ok}): stdout={:?} stderr={:?}",
            truncate(stdout),
            truncate(stderr)
        ));
    };
    if let Some(e) = value.get("error") {
        return Err(format!("{what} failed: {e}"));
    }
    if !ok {
        return Err(format!(
            "{what} failed: stdout={:?} stderr={:?}",
            truncate(stdout),
            truncate(stderr)
        ));
    }
    Ok(value)
}

fn truncate(s: &str) -> String {
    let t = s.trim();
    if t.len() <= 800 {
        t.to_string()
    } else {
        format!("{}…", &t[..800])
    }
}

fn os_args(args: &[&str]) -> Vec<OsString> {
    args.iter().map(|s| OsString::from(s)).collect()
}

async fn mxc_operation(
    exe: &Path,
    operation: &str,
    container_id: Option<&str>,
    config_dir: &Path,
    file_name: &str,
    config: Value,
    timeout: Duration,
) -> Result<Value, String> {
    let cfg_path = config_dir.join(file_name);
    std::fs::write(
        &cfg_path,
        serde_json::to_vec_pretty(&config).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("write {}: {e}", cfg_path.display()))?;
    let log_path = config_dir.join(format!("{operation}.log"));
    let mut args: Vec<OsString> = vec![
        "--operation".into(),
        operation.into(),
        "--config".into(),
        cfg_path.into_os_string(),
        "--log-file".into(),
        log_path.clone().into_os_string(),
    ];
    if let Some(id) = container_id {
        args.push("--container-id".into());
        args.push(id.into());
    }
    let (ok, stdout, stderr) =
        run_tool(exe, &args, timeout, &format!("mxc {operation}"))
            .await
            .map_err(|e| {
                if log_path.exists() {
                    format!("{e} (log: {})", log_path.display())
                } else {
                    e
                }
            })?;
    parse_envelope(&stdout, &stderr, ok, &format!("mxc {operation}"))
}

/// Deprovision a stale MXC agent account by its deterministic sandbox id.
pub async fn deprovision_stale_user(
    exe: &Path,
    name: &str,
    timeout: Duration,
) -> Result<(), String> {
    let id = crate::users::iso_sandbox_id(name);
    let cfg_dir = std::env::temp_dir().join(format!(
        "lowbox-user-prune-{}-{:08x}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&cfg_dir)
        .map_err(|e| format!("create {}: {e}", cfg_dir.display()))?;
    let res = mxc_operation(
        exe,
        "deprovision",
        Some(&id),
        &cfg_dir,
        "deprovision.json",
        serde_json::json!({"version": "0.9.0-alpha"}),
        timeout,
    )
    .await;
    let _ = std::fs::remove_dir_all(&cfg_dir);
    res.map(|_| ())
}

async fn deprovision_mxc_host(
    exe: &Path,
    host_id: &str,
    config_dir: &Path,
    session_user: Option<&str>,
    data_dir: &Path,
    timeout: Duration,
) {
    let result = mxc_operation(
        exe,
        "deprovision",
        Some(host_id),
        config_dir,
        "deprovision.json",
        serde_json::json!({"version": "0.9.0-alpha"}),
        timeout,
    )
    .await;
    if let Some(user) = session_user {
        if result.is_err() || crate::users::user_exists(user) {
            if let Err(e) = deprovision_stale_user(exe, user, timeout).await {
                tracing::warn!(user = %user, error = %e, "mxc deprovision failed");
            }
        }
        if crate::users::user_exists(user) {
            tracing::warn!(
                user = %user,
                "temporary MXC user still exists; run `lowbox users prune`"
            );
        } else {
            crate::users::forget_created_user(data_dir, user);
        }
    } else if let Err(e) = result {
        tracing::warn!(host = %host_id, error = %e, "mxc deprovision failed");
    }
}

async fn mxc_cleanup(
    exe: &Path,
    container_id: &str,
    config_dir: &Path,
    timeout: Duration,
) {
    for op in ["stop", "deprovision"] {
        let file = format!("{op}.json");
        let _ = mxc_operation(
            exe,
            op,
            Some(container_id),
            config_dir,
            &file,
            serde_json::json!({"version": "0.9.0-alpha"}),
            timeout,
        )
        .await;
    }
}

fn apply_session_ace(
    broker: &Broker,
    outer_id: &str,
    path: &Path,
    sid: &str,
    mask: u32,
) -> Result<(), String> {
    let norm = crate::paths::normalize_dos_lexical(&path.to_string_lossy())
        .unwrap_or_else(|_| path.to_string_lossy().to_string());
    let is_dir = crate::paths::is_directory(&norm);
    broker
        .acl
        .apply_ace_standing(outer_id, &norm, sid, mask, false, is_dir)
}

async fn provision_mxc(
    broker: &Arc<Broker>,
    outer_id: &str,
    config_dir: &Path,
    workspace: &str,
    lowboxd_exe: &Path,
    hook_dll: &Path,
) -> Result<ProvisionedHost, (i32, String)> {
    let Some(exe) = broker.host_config.mxc_exec.clone() else {
        return Err((
            err::UNSUPPORTED,
            "host mxc-session requires the MXC executor (wxc-exec.exe) with the isolation_session backend"
                .into(),
        ));
    };
    let op_timeout = Duration::from_millis(broker.host_config.op_timeout_ms);
    let boot_timeout = Duration::from_millis(broker.host_config.boot_timeout_ms);

    let provision_cfg = serde_json::json!({
        "version": "0.9.0-alpha",
        "containment": "isolation_session",
        "network": {
            "egress": { "default": "allow" },
            "ingress": { "default": "allow", "hostLoopback": "allow" }
        }
    });
    let env = mxc_operation(
        &exe,
        "provision",
        None,
        config_dir,
        "provision.json",
        provision_cfg,
        op_timeout,
    )
    .await
    .map_err(|e| (err::INTERNAL_ERROR, format!("host mxc-session provision: {e}")))?;
    let result = env.get("result").cloned().unwrap_or(Value::Null);
    let Some(sandbox_id) = result
        .get("sandboxId")
        .and_then(|v| v.as_str())
        .map(str::to_string)
    else {
        return Err((
            err::INTERNAL_ERROR,
            format!("mxc provision returned no result.sandboxId: {env}"),
        ));
    };
    let metadata = result.get("metadata").cloned();

    let agent_sid = metadata
        .as_ref()
        .and_then(|m| m.get("agentUserSid"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let agent_user = metadata
        .as_ref()
        .and_then(|m| m.get("agentUserName"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let ephemeral = metadata
        .as_ref()
        .and_then(|m| m.get("ephemeralWorkspacePath"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);

    if let Some(sid) = &agent_sid {
        if let Err(e) = apply_session_ace(
            broker,
            outer_id,
            Path::new(workspace),
            sid,
            crate::acl::MASK_SESSION_HOST,
        ) {
            let _ = broker.acl.remove_sandbox(outer_id);
            mxc_cleanup(&exe, &sandbox_id, config_dir, op_timeout).await;
            return Err((
                err::INTERNAL_ERROR,
                format!("grant session identity {sid} workspace access: {e}"),
            ));
        }
        // The inner broker and hook DLL must be readable/executable by the
        // session identity (MXC shares the machine filesystem).
        let mut dirs: Vec<PathBuf> = Vec::new();
        for p in [lowboxd_exe, hook_dll] {
            if let Some(dir) = p.parent() {
                dirs.push(dir.to_path_buf());
            }
        }
        for dir in dirs {
            if let Err(e) = apply_session_ace(broker, outer_id, &dir, sid, crate::acl::MASK_READ) {
                tracing::warn!(dir = %dir.display(), error = %e, "mxc session read grant failed");
            }
        }
    } else {
        tracing::warn!("mxc provision returned no agentUserSid; skipping workspace/session ACL grants");
    }

    let inner_data_host = match &ephemeral {
        Some(p) => p.join("lowbox-data"),
        None => config_dir.join("inner-data"),
    };
    if let Err(e) = std::fs::create_dir_all(&inner_data_host) {
        broker.acl.remove_sandbox(outer_id).ok();
        mxc_cleanup(&exe, &sandbox_id, config_dir, op_timeout).await;
        return Err((
            err::INTERNAL_ERROR,
            format!("create inner data dir {}: {e}", inner_data_host.display()),
        ));
    }
    let inner_data_guest = inner_data_host.to_string_lossy().to_string();

    let start_cfg = serde_json::json!({"version": "0.9.0-alpha"});
    if let Err(e) = mxc_operation(
        &exe,
        "start",
        Some(&sandbox_id),
        config_dir,
        "start.json",
        start_cfg,
        op_timeout,
    )
    .await
    {
        broker.acl.remove_sandbox(outer_id).ok();
        mxc_cleanup(&exe, &sandbox_id, config_dir, op_timeout).await;
        return Err((err::INTERNAL_ERROR, format!("host mxc-session start: {e}")));
    }

    let (client, child) = match spawn_mxc_inner(
        &exe,
        &sandbox_id,
        config_dir,
        &inner_data_guest,
        lowboxd_exe,
        hook_dll,
        boot_timeout,
    )
    .await
    {
        Ok(x) => x,
        Err(e) => {
            broker.acl.remove_sandbox(outer_id).ok();
            mxc_cleanup(&exe, &sandbox_id, config_dir, op_timeout).await;
            return Err((
                err::INTERNAL_ERROR,
                format!("host mxc-session inner broker: {e}"),
            ));
        }
    };
    if let Some(name) = &agent_user {
        crate::users::record_created_user(
            &broker.data_dir,
            name,
            agent_sid.as_deref().unwrap_or(""),
        );
    }
    Ok(ProvisionedHost {
        kind: HostKind::MxcSession,
        client,
        host_id: sandbox_id,
        config_dir: config_dir.to_path_buf(),
        inner_workspace: workspace.to_string(),
        inner_data_guest,
        inner_data_host,
        guest_relay_dir: None,
        relay_host_dir: None,
        session_sid: agent_sid.clone(),
        session_user: agent_user.clone(),
        data_dir: broker.data_dir.clone(),
        child: Some(child),
        mxc_exec: Some(exe),
        wsb_exe: None,
        docker_exe: None,
        op_timeout,
    })
}

/// Start a fresh inner broker inside an MXC session.
async fn spawn_mxc_inner(
    exe: &Path,
    host_id: &str,
    config_dir: &Path,
    inner_data_guest: &str,
    lowboxd_exe: &Path,
    hook_dll: &Path,
    boot_timeout: Duration,
) -> Result<(RelayClient, Child), String> {
    // Runs as a `cmd /c` line. cmd drops the outermost pair of quotes and keeps
    // the ones inside; arguments after `--` would arrive without usable quotes.
    let command_line = format!(
        "\"\"{}\" --inner --data-dir \"{inner_data_guest}\" --hook-dll \"{}\"\"",
        lowboxd_exe.display(),
        hook_dll.display()
    );
    let exec_cfg = serde_json::json!({
        "version": "0.9.0-alpha",
        "process": { "timeout": 0, "commandLine": command_line }
    });
    let exec_cfg_path = config_dir.join("exec.json");
    std::fs::write(
        &exec_cfg_path,
        serde_json::to_vec_pretty(&exec_cfg).unwrap_or_default(),
    )
    .map_err(|e| format!("write exec config: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.arg("--operation")
        .arg("exec")
        .arg("--container-id")
        .arg(host_id)
        .arg("--config")
        .arg(&exec_cfg_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn mxc exec: {e}"))?;
    let stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                tracing::debug!(target: "lowbox-inner", "{line}");
            }
        });
    }
    let client = RelayClient::from_stdio(stdout, stdin);
    match wait_inner_hello(&client, &mut child, boot_timeout, "mxc-session").await {
        Ok(()) => Ok((client, child)),
        Err(e) => {
            client.close();
            kill_child_tree(&mut child).await;
            Err(format!("inner broker: {e}"))
        }
    }
}

/// Start a stopped MXC session again and launch a fresh inner broker in it.
pub async fn resume_mxc_host(
    broker: &Arc<Broker>,
    stopped: StoppedHost,
    lowboxd_exe: &Path,
    hook_dll: &Path,
) -> Result<ProvisionedHost, (i32, String)> {
    let Some(exe) = stopped.mxc_exec.clone() else {
        return Err((
            err::UNSUPPORTED,
            "host mxc-session requires the MXC executor (wxc-exec.exe)".into(),
        ));
    };
    let op_timeout = stopped.op_timeout;
    let boot_timeout = Duration::from_millis(broker.host_config.boot_timeout_ms);
    if let Err(e) = mxc_operation(
        &exe,
        "start",
        Some(&stopped.host_id),
        &stopped.config_dir,
        "start.json",
        serde_json::json!({"version": "0.9.0-alpha"}),
        op_timeout,
    )
    .await
    {
        deprovision_mxc_host(
            &exe,
            &stopped.host_id,
            &stopped.config_dir,
            stopped.session_user.as_deref(),
            &stopped.data_dir,
            op_timeout,
        )
        .await;
        return Err((err::INTERNAL_ERROR, format!("host mxc-session start: {e}")));
    }
    let (client, child) = match spawn_mxc_inner(
        &exe,
        &stopped.host_id,
        &stopped.config_dir,
        &stopped.inner_data_guest,
        lowboxd_exe,
        hook_dll,
        boot_timeout,
    )
    .await
    {
        Ok(x) => x,
        Err(e) => {
            deprovision_mxc_host(
                &exe,
                &stopped.host_id,
                &stopped.config_dir,
                stopped.session_user.as_deref(),
                &stopped.data_dir,
                op_timeout,
            )
            .await;
            return Err((
                err::INTERNAL_ERROR,
                format!("host mxc-session inner broker: {e}"),
            ));
        }
    };
    Ok(ProvisionedHost {
        kind: HostKind::MxcSession,
        client,
        host_id: stopped.host_id,
        config_dir: stopped.config_dir,
        inner_workspace: stopped.inner_workspace,
        inner_data_guest: stopped.inner_data_guest,
        inner_data_host: stopped.inner_data_host,
        guest_relay_dir: None,
        relay_host_dir: None,
        session_sid: stopped.session_sid,
        session_user: stopped.session_user,
        data_dir: stopped.data_dir,
        child: Some(child),
        mxc_exec: Some(exe),
        wsb_exe: None,
        docker_exe: None,
        op_timeout,
    })
}

async fn wait_inner_hello(
    client: &RelayClient,
    child: &mut Child,
    timeout: Duration,
    label: &str,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + timeout;
    let hello = client.hello("lowbox-outer");
    tokio::pin!(hello);
    loop {
        tokio::select! {
            res = &mut hello => {
                return res.map(|_| ()).map_err(|e| format!("hello failed: {e}"));
            }
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                if let Ok(Some(status)) = child.try_wait() {
                    return Err(format!("inner broker process exited early: {status}"));
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(format!("{label} inner broker did not become ready in {} ms", timeout.as_millis()));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Windows containers (Docker Engine on Windows, HCS/containerd backend)

async fn docker_rm_force(exe: &Path, name: &str, timeout: Duration) {
    let out = tokio::time::timeout(
        timeout,
        Command::new(exe)
            .args(["rm", "-f", name])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await;
    match out {
        Ok(Ok(o)) if o.status.success() => {}
        Ok(Ok(o)) => tracing::debug!(
            host = %name,
            stdout = %truncate(&String::from_utf8_lossy(&o.stdout)),
            stderr = %truncate(&String::from_utf8_lossy(&o.stderr)),
            "docker rm -f returned non-zero"
        ),
        Ok(Err(e)) => tracing::debug!(host = %name, error = %e, "docker rm -f spawn failed"),
        Err(_) => tracing::debug!(host = %name, "docker rm -f timed out"),
    }
}

fn stage_container_runtime(lowboxd_exe: &Path, install_host_dir: &Path) {
    let sys32 = PathBuf::from(r"C:\Windows\System32");
    for runtime in ["vcruntime140.dll", "vcruntime140_1.dll"] {
        let candidates = [
            lowboxd_exe
                .parent()
                .map(|p| p.join(runtime))
                .unwrap_or_default(),
            sys32.join(runtime),
        ];
        if let Some(src) = candidates.into_iter().find(|p| p.is_file()) {
            if let Err(e) = std::fs::copy(&src, install_host_dir.join(runtime)) {
                tracing::warn!(runtime, src = %src.display(), error = %e, "stage container runtime failed");
            }
        }
    }
}

fn container_name_for(outer_id: &str) -> String {
    let mut out = String::from("lowbox-");
    for c in outer_id.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
            out.push(c);
        } else {
            out.push('-');
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn provision_container(
    broker: &Arc<Broker>,
    outer_id: &str,
    config_dir: &Path,
    workspace: &str,
    profile: &Profile,
    lowboxd_exe: &Path,
    hook_dll: &Path,
) -> Result<ProvisionedHost, (i32, String)> {
    let Some(docker_exe) = broker.host_config.docker_exe.clone() else {
        return Err((
            err::UNSUPPORTED,
            "host windows-container requires Docker Engine with Windows containers (docker.exe; override with LOWBOX_DOCKER)"
                .into(),
        ));
    };
    let op_timeout = Duration::from_millis(broker.host_config.op_timeout_ms);
    let boot_timeout = Duration::from_millis(broker.host_config.boot_timeout_ms);
    let container_name = container_name_for(outer_id);

    let relay_host_dir = config_dir.join("relay");
    std::fs::create_dir_all(relay_host_dir.join("kept")).map_err(|e| {
        (
            err::INTERNAL_ERROR,
            format!("create container relay dir {}: {e}", relay_host_dir.display()),
        )
    })?;

    let install_host_dir = config_dir.join("install");
    std::fs::create_dir_all(&install_host_dir).map_err(|e| {
        (
            err::INTERNAL_ERROR,
            format!("create container install staging dir: {e}"),
        )
    })?;
    let lowboxd_name = lowboxd_exe
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("lowboxd.exe");
    let hook_name = hook_dll
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("lowbox_hook.dll");
    for src in [lowboxd_exe.to_path_buf(), hook_dll.to_path_buf()] {
        let dst = install_host_dir.join(src.file_name().unwrap_or_default());
        std::fs::copy(&src, &dst).map_err(|e| {
            (
                err::INTERNAL_ERROR,
                format!("stage {} -> {}: {e}", src.display(), dst.display()),
            )
        })?;
    }
    stage_container_runtime(lowboxd_exe, &install_host_dir);

    let launch_cmd = format!(
        "@echo off\r\nif not exist \"C:\\LowboxHook\" mkdir \"C:\\LowboxHook\"\r\ncopy /Y \"C:\\LowboxInstall0\\vcruntime140.dll\" \"C:\\Windows\\System32\\vcruntime140.dll\" >nul 2>&1\r\ncopy /Y \"C:\\LowboxInstall0\\vcruntime140_1.dll\" \"C:\\Windows\\System32\\vcruntime140_1.dll\" >nul 2>&1\r\ncopy /Y \"C:\\LowboxInstall0\\{hook_name}\" \"C:\\LowboxHook\\{hook_name}\" >nul\r\ncopy /Y \"C:\\LowboxInstall0\\vcruntime140.dll\" \"C:\\LowboxHook\\vcruntime140.dll\" >nul 2>&1\r\ncopy /Y \"C:\\LowboxInstall0\\vcruntime140_1.dll\" \"C:\\LowboxHook\\vcruntime140_1.dll\" >nul 2>&1\r\nicacls \"C:\\LowboxHook\" /grant \"*S-1-15-2-1:(OI)(CI)RX\" /grant \"*S-1-15-2-2:(OI)(CI)RX\" >nul 2>&1\r\nset LOWBOX_KEPT_HOMES_DIR=C:\\LowboxRelay\\kept\r\nset LOWBOX_HOST_FORCE_ROOTS=1\r\n\"C:\\LowboxInstall0\\{lowboxd_name}\" --inner --data-dir C:\\LowboxData --hook-dll \"C:\\LowboxHook\\{hook_name}\"\r\n"
    );
    std::fs::write(relay_host_dir.join("launch.cmd"), launch_cmd).map_err(|e| {
        (
            err::INTERNAL_ERROR,
            format!("write container launch script: {e}"),
        )
    })?;

    let host_ws =
        crate::paths::normalize_dos_lexical(workspace).unwrap_or_else(|_| workspace.to_string());
    let same_drive_ws = host_ws.len() >= 3
        && host_ws.as_bytes()[0].eq_ignore_ascii_case(&b'c')
        && host_ws.as_bytes()[1] == b':';
    let guest_ws = if same_drive_ws {
        host_ws.clone()
    } else {
        r"C:\LowboxWorkspace".to_string()
    };
    let inner_data_guest = r"C:\LowboxData".to_string();
    let image = profile
        .host
        .image
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| broker.host_config.container_image.clone());
    let isolation = profile.host.isolation.clone();

    // Clear a stale container with the same generated name (e.g. after a
    // broker crash) before starting a fresh one.
    docker_rm_force(&docker_exe, &container_name, op_timeout).await;

    let mut args: Vec<OsString> = vec![
        "run".into(),
        "--rm".into(),
        "-i".into(),
        "--name".into(),
        container_name.clone().into(),
    ];
    if let Some(iso) = isolation.as_deref() {
        if iso != "default" {
            args.push("--isolation".into());
            args.push(iso.into());
        }
    }
    if profile.network.mode == NetworkMode::None {
        args.push("--network".into());
        args.push("none".into());
    }
    args.push("--mount".into());
    args.push(format!("type=bind,source={host_ws},target={guest_ws}").into());
    args.push("--mount".into());
    args.push(
        format!(
            "type=bind,source={},target=C:\\LowboxRelay",
            relay_host_dir.display()
        )
        .into(),
    );
    args.push("--mount".into());
    args.push(
        format!(
            "type=bind,source={},target=C:\\LowboxInstall0,readonly",
            install_host_dir.display()
        )
        .into(),
    );
    args.push("--entrypoint".into());
    args.push("cmd".into());
    args.push(image.into());
    args.push("/c".into());
    args.push(r"C:\LowboxRelay\launch.cmd".into());

    let mut cmd = Command::new(&docker_exe);
    cmd.args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Err((
                err::INTERNAL_ERROR,
                format!("spawn docker run: {e}"),
            ));
        }
    };
    let stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr_buf = Arc::new(std::sync::Mutex::new(String::new()));
    if let Some(stderr) = child.stderr.take() {
        let buf = stderr_buf.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Ok(mut b) = buf.lock() {
                    if b.len() < 4096 {
                        b.push_str(&line);
                        b.push('\n');
                    }
                }
            }
        });
    }
    let client = RelayClient::from_stdio(stdout, stdin);
    match wait_inner_hello(&client, &mut child, boot_timeout, "windows-container").await {
        Ok(()) => Ok(ProvisionedHost {
            kind: HostKind::WindowsContainer,
            client,
            host_id: container_name,
            config_dir: config_dir.to_path_buf(),
            inner_workspace: guest_ws,
            inner_data_guest,
            inner_data_host: config_dir.join("inner-data"),
            guest_relay_dir: Some(r"C:\LowboxRelay".to_string()),
            relay_host_dir: Some(relay_host_dir),
            session_sid: None,
            session_user: None,
            data_dir: broker.data_dir.clone(),
            child: Some(child),
            mxc_exec: None,
            wsb_exe: None,
            docker_exe: Some(docker_exe.clone()),
            op_timeout,
        }),
        Err(e) => {
            client.close();
            kill_child_tree(&mut child).await;
            docker_rm_force(&docker_exe, &container_name, op_timeout).await;
            let stderr = stderr_buf.lock().map(|b| b.clone()).unwrap_or_default();
            Err((
                err::INTERNAL_ERROR,
                format!(
                    "windows-container inner broker: {e}; docker stderr={:?}",
                    truncate(&stderr)
                ),
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Windows Sandbox (wsb CLI)

#[derive(Debug, Clone)]
struct MappedFolder {
    host: PathBuf,
    guest: String,
    read_only: bool,
}


async fn wsb_stop_best_effort(exe: &Path, id: &str, timeout: Duration) {
    match tokio::time::timeout(
        timeout,
        Command::new(exe)
            .args(["stop", "--id", id, "--raw"])
            .stdin(Stdio::null())
            .output(),
    )
    .await
    {
        Ok(Ok(o)) if o.status.success() => {}
        Ok(Ok(o)) => tracing::warn!(
            host = %id,
            stdout = %truncate(&String::from_utf8_lossy(&o.stdout)),
            stderr = %truncate(&String::from_utf8_lossy(&o.stderr)),
            "wsb stop failed"
        ),
        Ok(Err(e)) => tracing::warn!(host = %id, error = %e, "wsb stop spawn failed"),
        Err(_) => tracing::warn!(host = %id, "wsb stop timed out"),
    }
}

async fn provision_wsb(
    broker: &Arc<Broker>,
    config_dir: &Path,
    workspace: &str,
    profile: &Profile,
    lowboxd_exe: &Path,
    hook_dll: &Path,
) -> Result<ProvisionedHost, (i32, String)> {
    let Some(wsb_exe) = broker.host_config.wsb_exe.clone() else {
        return Err((
            err::UNSUPPORTED,
            "host windows-sandbox requires the wsb CLI (Windows Pro/Enterprise with Hyper-V)"
                .into(),
        ));
    };
    let op_timeout = Duration::from_millis(broker.host_config.op_timeout_ms);
    let boot_timeout = Duration::from_millis(broker.host_config.boot_timeout_ms);

    let relay_host_dir = config_dir.join("relay");
    std::fs::create_dir_all(&relay_host_dir).map_err(|e| {
        (
            err::INTERNAL_ERROR,
            format!("create wsb relay dir {}: {e}", relay_host_dir.display()),
        )
    })?;
    // Existing files are propagated into the guest; new host-created entries
    // are not always visible after mount, so pre-create the relay files.
    for name in ["in.txt", "out.txt", "heartbeat"] {
        let _ = std::fs::write(relay_host_dir.join(name), b"");
    }
    let _ = std::fs::create_dir_all(relay_host_dir.join("kept"));
    let guest_relay = r"C:\LowboxRelay";
    // SQLite WAL needs normal guest filesystem semantics; mapped folders are a
    // network-style share, so the inner broker state lives on the VM disk.
    let inner_data_guest = r"C:\LowboxData".to_string();

    let host_ws = crate::paths::normalize_dos_lexical(workspace).unwrap_or_else(|_| workspace.to_string());
    let same_drive_ws = host_ws.len() >= 3 && host_ws.as_bytes()[0].eq_ignore_ascii_case(&b'c') && host_ws.as_bytes()[1] == b':';
    let guest_ws = if same_drive_ws {
        host_ws.clone()
    } else {
        r"C:\LowboxWorkspace".to_string()
    };

    let mut mapped: Vec<MappedFolder> = Vec::new();
    let mut seen_host: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let add_mapping = |mapped: &mut Vec<MappedFolder>,
                       seen: &mut std::collections::HashMap<String, String>,
                       host: PathBuf,
                       guest: String,
                       read_only: bool|
     -> String {
        let key = path_key(&host);
        if let Some(existing_guest) = seen.get(&key) {
            return existing_guest.clone();
        }
        seen.insert(key, guest.clone());
        mapped.push(MappedFolder {
            host,
            guest: guest.clone(),
            read_only,
        });
        guest
    };

    let guest_ws_actual = add_mapping(
        &mut mapped,
        &mut seen_host,
        PathBuf::from(&host_ws),
        guest_ws.clone(),
        false,
    );
    let guest_relay_actual = add_mapping(
        &mut mapped,
        &mut seen_host,
        relay_host_dir.clone(),
        guest_relay.to_string(),
        false,
    );

    // Stage the inner broker binaries (and the MSVC runtime, which a fresh
    // Windows Sandbox image does not include) into one read-only mapped dir.
    let install_host_dir = config_dir.join("install");
    std::fs::create_dir_all(&install_host_dir).map_err(|e| {
        (
            err::INTERNAL_ERROR,
            format!("create wsb install staging dir: {e}"),
        )
    })?;
    let lowboxd_name = lowboxd_exe
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("lowboxd.exe");
    let hook_name = hook_dll
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("lowbox_hook.dll");
    for src in [lowboxd_exe.to_path_buf(), hook_dll.to_path_buf()] {
        let dst = install_host_dir.join(src.file_name().unwrap_or_default());
        std::fs::copy(&src, &dst).map_err(|e| {
            (
                err::INTERNAL_ERROR,
                format!("stage {} -> {}: {e}", src.display(), dst.display()),
            )
        })?;
    }
    let sys32 = PathBuf::from(r"C:\Windows\System32");
    for runtime in ["vcruntime140.dll", "vcruntime140_1.dll"] {
        let candidates = [
            lowboxd_exe
                .parent()
                .map(|p| p.join(runtime))
                .unwrap_or_default(),
            sys32.join(runtime),
        ];
        if let Some(src) = candidates.into_iter().find(|p| p.is_file()) {
            let _ = std::fs::copy(&src, install_host_dir.join(runtime));
        }
    }
    let guest_install_dir = add_mapping(
        &mut mapped,
        &mut seen_host,
        install_host_dir,
        r"C:\LowboxInstall0".to_string(),
        true,
    );
    let guest_lowboxd = format!(r"{guest_install_dir}\{lowboxd_name}");
    let guest_hook = format!(r"{guest_install_dir}\{hook_name}");

    // The hook DLL is copied to guest-local storage and granted AAP RX there:
    // mapped-folder ACLs are not AppContainer-readable and may be read-only.
    let launch_cmd = format!(
        "@echo off\r\nif not exist \"C:\\LowboxHook\" mkdir \"C:\\LowboxHook\"\r\ncopy /Y \"C:\\LowboxInstall0\\vcruntime140.dll\" \"C:\\Windows\\System32\\vcruntime140.dll\" >nul 2>&1\r\ncopy /Y \"C:\\LowboxInstall0\\vcruntime140_1.dll\" \"C:\\Windows\\System32\\vcruntime140_1.dll\" >nul 2>&1\r\ncopy /Y \"{guest_hook}\" \"C:\\LowboxHook\\{hook_name}\" >nul\r\ncopy /Y \"C:\\LowboxInstall0\\vcruntime140.dll\" \"C:\\LowboxHook\\vcruntime140.dll\" >nul 2>&1\r\ncopy /Y \"C:\\LowboxInstall0\\vcruntime140_1.dll\" \"C:\\LowboxHook\\vcruntime140_1.dll\" >nul 2>&1\r\nicacls \"C:\\LowboxHook\" /grant \"*S-1-15-2-1:(OI)(CI)RX\" /grant \"*S-1-15-2-2:(OI)(CI)RX\" >nul 2>&1\r\nset LOWBOX_KEPT_HOMES_DIR=\"{guest_relay_actual}\\kept\"\r\nset LOWBOX_HOST_FORCE_ROOTS=1\r\n\"{guest_lowboxd}\" --inner --relay-dir \"{guest_relay_actual}\" --data-dir \"{inner_data_guest}\" --hook-dll \"C:\\LowboxHook\\{hook_name}\" 2>> \"{guest_relay_actual}\\inner.log\"\r\n"
    );
    std::fs::write(relay_host_dir.join("launch.cmd"), launch_cmd).map_err(|e| {
        (
            err::INTERNAL_ERROR,
            format!("write wsb launch script: {e}"),
        )
    })?;

    let networking = match profile.network.mode {
        NetworkMode::None => "Disable",
        NetworkMode::Filtered | NetworkMode::Full => "Enable",
    };
    let mut xml = String::from("<Configuration>");
    xml.push_str(&format!("<Networking>{networking}</Networking>"));
    xml.push_str("<MappedFolders>");
    for m in &mapped {
        xml.push_str(&format!(
            "<MappedFolder><HostFolder>{}</HostFolder><SandboxFolder>{}</SandboxFolder><ReadOnly>{}</ReadOnly></MappedFolder>",
            xml_escape(&m.host.to_string_lossy()),
            xml_escape(&m.guest),
            if m.read_only { "true" } else { "false" }
        ));
    }
    xml.push_str("</MappedFolders></Configuration>");

    let (ok, stdout, stderr) = run_tool(
        &wsb_exe,
        &os_args(&["start", "--raw", "--config", &xml]),
        op_timeout,
        "wsb start",
    )
    .await
    .map_err(|e| (err::INTERNAL_ERROR, e))?;
    let start_value = parse_envelope(&stdout, &stderr, ok, "wsb start")
        .map_err(|e| (err::INTERNAL_ERROR, e))?;
    let Some(wsb_id) = start_value
        .get("Id")
        .or_else(|| start_value.get("id"))
        .or_else(|| start_value.get("sandboxId"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
    else {
        return Err((
            err::INTERNAL_ERROR,
            format!("wsb start returned no Id: {start_value}"),
        ));
    };

    // Wait until the guest can execute commands as System.
    let ready_deadline = tokio::time::Instant::now() + boot_timeout;
    #[allow(unused_assignments)]
    let mut last_ready_err = String::new();
    loop {
        let attempt = tokio::time::timeout(
            Duration::from_secs(15),
            Command::new(&wsb_exe)
                .args([
                    "exec",
                    "--id",
                    &wsb_id,
                    "-c",
                    "cmd /c exit 0",
                    "-r",
                    "System",
                    "--raw",
                ])
                .stdin(Stdio::null())
                .output(),
        )
        .await;
        match attempt {
            Ok(Ok(o)) if o.status.success() => {
                let so = String::from_utf8_lossy(&o.stdout);
                let exit_ok = serde_json::from_str::<Value>(so.trim())
                    .ok()
                    .and_then(|v| v.get("ExitCode").and_then(|c| c.as_i64()))
                    == Some(0);
                if exit_ok || so.trim().is_empty() {
                    break;
                }
                last_ready_err = format!(
                    "stdout={:?} stderr={:?}",
                    truncate(&so),
                    truncate(&String::from_utf8_lossy(&o.stderr))
                );
            }
            Ok(Ok(o)) => {
                last_ready_err = format!(
                    "status={} stdout={:?} stderr={:?}",
                    o.status,
                    truncate(&String::from_utf8_lossy(&o.stdout)),
                    truncate(&String::from_utf8_lossy(&o.stderr))
                );
            }
            Ok(Err(e)) => last_ready_err = format!("spawn wsb exec: {e}"),
            Err(_) => last_ready_err = "wsb exec readiness timed out".into(),
        }
        if tokio::time::Instant::now() >= ready_deadline {
            wsb_stop_best_effort(&wsb_exe, &wsb_id, op_timeout).await;
            return Err((
                err::INTERNAL_ERROR,
                format!(
                    "windows-sandbox guest not ready in {} ms: {last_ready_err}",
                    boot_timeout.as_millis()
                ),
            ));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let mut cmd = Command::new(&wsb_exe);
    cmd.args([
        "exec",
        "--id",
        &wsb_id,
        "-c",
        r"cmd /c C:\LowboxRelay\launch.cmd",
        "-r",
        "System",
        "--raw",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            wsb_stop_best_effort(&wsb_exe, &wsb_id, op_timeout).await;
            return Err((
                err::INTERNAL_ERROR,
                format!("spawn wsb exec inner broker: {e}"),
            ));
        }
    };
    let inner_out = Arc::new(std::sync::Mutex::new(String::new()));
    if let Some(out) = child.stdout.take() {
        let buf = inner_out.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(out).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Ok(mut b) = buf.lock() {
                    if b.len() < 4096 {
                        b.push_str(&line);
                        b.push('\n');
                    }
                }
            }
        });
    }
    if let Some(err) = child.stderr.take() {
        let buf = inner_out.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Ok(mut b) = buf.lock() {
                    if b.len() < 4096 {
                        b.push_str(&line);
                        b.push('\n');
                    }
                }
            }
        });
    }
    let client = RelayClient::from_file_dir(relay_host_dir.clone());
    match wait_inner_hello(&client, &mut child, boot_timeout, "windows-sandbox").await {
        Ok(()) => Ok(ProvisionedHost {
            kind: HostKind::WindowsSandbox,
            client,
            host_id: wsb_id,
            config_dir: config_dir.to_path_buf(),
            inner_workspace: guest_ws_actual,
            inner_data_guest,
            inner_data_host: config_dir.join("inner-data"),
            guest_relay_dir: Some(guest_relay_actual),
            relay_host_dir: Some(relay_host_dir),
            session_sid: None,
            session_user: None,
            data_dir: broker.data_dir.clone(),
            child: Some(child),
            mxc_exec: None,
            wsb_exe: Some(wsb_exe),
            docker_exe: None,
            op_timeout,
        }),
        Err(e) => {
            client.close();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            kill_child_tree(&mut child).await;
            let guest_log = std::fs::read_to_string(relay_host_dir.join("inner.log"))
                .unwrap_or_default();
            let out = inner_out.lock().map(|b| b.clone()).unwrap_or_default();
            wsb_stop_best_effort(&wsb_exe, &wsb_id, op_timeout).await;
            Err((
                err::INTERNAL_ERROR,
                format!(
                    "windows-sandbox inner broker: {e}; wsb_exec={:?}; inner_log={:?}",
                    truncate(&out),
                    truncate(&guest_log)
                ),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn output_is_returned_from_files() {
        let cmd = Path::new(r"C:\Windows\System32\cmd.exe");
        let args = os_args(&["/c", "echo out-text & echo err-text 1>&2"]);
        let (ok, out, err) = run_tool(cmd, &args, Duration::from_secs(10), "test")
            .await
            .unwrap();
        assert!(ok);
        assert!(out.contains("out-text"), "{out:?}");
        assert!(err.contains("err-text"), "{err:?}");
    }

    #[tokio::test]
    async fn a_timed_out_tool_is_killed_and_reports_partial_output() {
        let cmd = Path::new(r"C:\Windows\System32\cmd.exe");
        let args = os_args(&[
            "/c",
            "echo partial-out & echo partial-err 1>&2 & ping -n 30 127.0.0.1 >nul",
        ]);
        let started = std::time::Instant::now();
        let err = run_tool(cmd, &args, Duration::from_millis(700), "test")
            .await
            .unwrap_err();
        assert!(err.contains("timed out after 700 ms"), "{err}");
        assert!(err.contains("partial-out"), "{err}");
        assert!(err.contains("partial-err"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(12),
            "the process tree was not killed promptly"
        );
    }
}
