//! Sandbox lifecycle: AppContainer/LPAC/restricted profiles, job objects,
//! private desktops, ConPTY/pipe stdio, hook DLL injection, and exec sessions.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{c_void, CString};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use lowbox_proto::rpc::*;
use windows_sys::Win32::Foundation::{
    CloseHandle, FILETIME, GetLastError, LocalFree, SetHandleInformation, GENERIC_READ,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DeriveCapabilitySidsFromName, FreeSid, GetTokenInformation,
    SetTokenInformation, TokenIntegrityLevel, PSID, SID_AND_ATTRIBUTES, TOKEN_ALL_ACCESS,
    WRITE_RESTRICTED, SECURITY_ATTRIBUTES, SECURITY_CAPABILITIES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    ClosePseudoConsole, CreatePseudoConsole, ResizePseudoConsole, COORD, HPCON,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, SetInformationJobObject, TerminateJobObject,
    JobObjectAssociateCompletionPortInformation, JobObjectBasicUIRestrictions,
    JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation,
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
    JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
    JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
    JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseWindowStation, CreateDesktopW, CreateWindowStationW, GetProcessWindowStation,
    GetUserObjectInformationW, SetProcessWindowStation, UOI_NAME,
};
use windows_sys::Win32::UI::WindowsAndMessaging::WINSTA_ALL_ACCESS;
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, GetCurrentProcess, GetExitCodeProcess,
    GetProcessTimes, OpenProcess, OpenProcessToken, ResumeThread, TerminateProcess,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION, PROCESS_TERMINATE, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, STARTUPINFOW, UpdateProcThreadAttribute,
};
use windows_sys::Win32::System::WindowsProgramming::PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
use windows_sys::Win32::System::SystemServices::SE_GROUP_ENABLED;

use crate::acl::{MASK_DENY, MASK_READ, MASK_WRITE};
use crate::broker::{apply_file_grant_acl, reapply_always_grants, Broker};
use crate::grants::Grants;
use crate::paths::{self, OwnedHandle};
use crate::profile::{self, DesktopMode, InjectMode, Policy, Profile, Tier};
use crate::util::{self, from_wide_buf, string_to_sid, wide_null, SidBuf};

// PROC_THREAD_ATTRIBUTE_* values (WinNT.h)
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;
const PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY: usize = 0x0002_0007;
const PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY: usize = 0x0002_000F;
const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;

// Mitigation policy bits (WinBase.h).
const MITIGATION_STRICT_HANDLE_CHECKS: u64 = 1u64 << 24;
const MITIGATION_WIN32K_SYSTEM_CALL_DISABLE: u64 = 1u64 << 28;

// Job notification messages (WinNT.h)
const JOB_OBJECT_MSG_NEW_PROCESS: u32 = 6;
const JOB_OBJECT_MSG_EXIT_PROCESS: u32 = 7;
const JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS: u32 = 8;
const JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT: u32 = 9;
const JOB_OBJECT_MSG_JOB_MEMORY_LIMIT: u32 = 10;
const JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT: u32 = 3;
const JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO: u32 = 4;

const SDDL_REVISION_1: u32 = 1;

pub struct Sandbox {
    pub id: String,
    pub name: String,
    pub profile_name: String,
    pub profile_path: Option<PathBuf>,
    pub appcontainer_name: String,
    pub policy: Arc<Policy>,
    pub workspace: String,
    pub home: String,
    pub container_sid: String,
    pub sid_buf: SidBuf,
    pub tier: Tier,
    pub host: String,
    pub owner: u64,
    pub job: Mutex<Option<OwnedHandle>>,
    pub iocp: Mutex<Option<OwnedHandle>>,
    pub iocp_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    pub desktop: Mutex<Option<DesktopHandle>>,
    pub winsta: Mutex<Option<WindowStationHandle>>,
    pub desktop_name: Option<String>,
    pub hook_pipe: String,
    pub hook_task: Mutex<Option<tokio::task::AbortHandle>>,
    pub frames: crate::frames::Frames,
    pub refused_probes: crate::hooks::RefusedProbes,
    pub grants: Arc<Grants>,
    pub wfp_guard: Mutex<Option<crate::wfp::WfpGuard>>,
    pub proxy_port: AtomicU16,
    pub proxy_task: Mutex<Option<tokio::task::AbortHandle>>,
    pub limit_hit: AtomicBool,
    pub state: Mutex<String>,
    pub broker: Weak<Broker>,
    pub remote: Option<Arc<crate::remote::RemoteSession>>,
}

pub struct DesktopHandle(pub windows_sys::Win32::Foundation::HANDLE);
unsafe impl Send for DesktopHandle {}
unsafe impl Sync for DesktopHandle {}
impl Drop for DesktopHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { windows_sys::Win32::System::StationsAndDesktops::CloseDesktop(self.0) };
        }
    }
}

pub struct WindowStationHandle(pub windows_sys::Win32::Foundation::HANDLE);
unsafe impl Send for WindowStationHandle {}
unsafe impl Sync for WindowStationHandle {}
impl Drop for WindowStationHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseWindowStation(self.0) };
        }
    }
}

pub struct Exec {
    pub id: String,
    pub sandbox_id: String,
    pub pid: u32,
    pub image: String,
    pub tag: Option<String>,
    pub process: Arc<OwnedHandle>,
    pub stdin: Mutex<Option<OwnedHandle>>,
    pub pty: Mutex<Option<HPCON>>,
    pub readers: Mutex<Vec<std::thread::JoinHandle<()>>>,
    pub exit_tx: tokio::sync::watch::Sender<Option<ExecExit>>,
    pub exited: AtomicBool,
    pub timeout_hit: AtomicBool,
    pub killed: AtomicBool,
    pub seq: AtomicU64,
    pub broker: Weak<Broker>,
    pub start: std::time::Instant,
    pub learn: bool,
    pub learn_log: Mutex<Vec<String>>,
}

impl Exec {
    pub fn write_stdin(&self, data: &[u8]) -> Result<(), String> {
        let guard = self.stdin.lock().unwrap();
        let Some(h) = guard.as_ref() else {
            return Err("stdin is not open".into());
        };
        let mut off = 0usize;
        while off < data.len() {
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    h.0,
                    data[off..].as_ptr(),
                    (data.len() - off) as u32,
                    &mut written,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err(format!("WriteFile: {}", std::io::Error::last_os_error()));
            }
            if written == 0 {
                return Err("WriteFile wrote 0 bytes".into());
            }
            off += written as usize;
        }
        Ok(())
    }

    pub fn close_stdin(&self) -> Result<(), String> {
        let mut guard = self.stdin.lock().unwrap();
        guard.take(); // OwnedHandle drop closes it
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        let guard = self.pty.lock().unwrap();
        let Some(hpc) = *guard else {
            return Err("exec has no pty".into());
        };
        let hr = unsafe {
            ResizePseudoConsole(
                hpc,
                COORD {
                    X: cols as i16,
                    Y: rows as i16,
                },
            )
        };
        if hr < 0 {
            return Err(format!("ResizePseudoConsole failed: 0x{:08x}", hr as u32));
        }
        Ok(())
    }

    pub fn kill(&self, tree: bool) -> Result<(), String> {
        self.killed.store(true, Ordering::SeqCst);
        if tree {
            kill_process_tree(self.pid)
        } else {
            kill_pid(self.pid)
        }
    }

    pub async fn wait_async(&self, timeout_ms: Option<u64>) -> Option<ExecExit> {
        if let Some(e) = self.exit_tx.borrow().clone() {
            return Some(e);
        }
        let mut rx = self.exit_tx.subscribe();
        let fut = async move {
            let guard = rx.wait_for(|v| v.is_some()).await.ok()?;
            guard.clone()
        };
        match timeout_ms {
            Some(ms) => tokio::time::timeout(Duration::from_millis(ms), fut)
                .await
                .ok()
                .flatten(),
            None => fut.await,
        }
    }

}

impl Sandbox {
    pub fn proxy_port_opt(&self) -> Option<u16> {
        let p = self.proxy_port.load(Ordering::SeqCst);
        if p == 0 {
            None
        } else {
            Some(p)
        }
    }
}

// ---------------------------------------------------------------------------
// sandbox creation

pub async fn create_sandbox(
    broker: &Arc<Broker>,
    client_id: u64,
    params: SandboxCreateParams,
) -> Result<SandboxCreateResult, (i32, String)> {
    let (profile, profile_name, profile_path) = profile::load_profile(
        &broker.data_dir.join("profiles"),
        params.profile.as_deref(),
        params.policy.as_deref(),
    )
    .map_err(|e| (err::INVALID_PARAMS, e))?;
    let host = params
        .host
        .clone()
        .or_else(|| profile.host.kind.clone())
        .unwrap_or_else(|| "local".into());
    let host_kind = crate::hosts::HostKind::parse(&host)
        .map_err(|e| (err::INVALID_PARAMS, e))?;
    let sandbox_id = util::random_id("sb");
    let mut sandbox_name = params
        .name
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| profile.sandbox.name.clone());
    sandbox_name = profile::sanitize_profile_name(&sandbox_name);
    // Avoid colliding live AppContainer names.
    {
        let existing: HashSet<String> = broker
            .sandboxes
            .lock()
            .unwrap()
            .values()
            .map(|s| s.appcontainer_name.clone())
            .collect();
        let base = profile::appcontainer_name(&sandbox_name);
        if existing.contains(&base) {
            sandbox_name = format!("{}-{}", sandbox_name, &sandbox_id[3..7]);
        }
    }
    let appcontainer_name = profile::appcontainer_name(&sandbox_name);

    let workspace_raw = params
        .workspace
        .clone()
        .unwrap_or_else(|| std::env::current_dir().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| r"C:\".into()));
    let workspace = paths::normalize_nt_path(&workspace_raw)
        .map_err(|e| (err::INVALID_PARAMS, format!("invalid workspace: {e}")))?;
    if !paths::is_directory(&workspace) {
        return Err((err::INVALID_PARAMS, format!("workspace does not exist: {workspace}")));
    }
    let home = util::local_app_data()
        .join("Packages")
        .join(&appcontainer_name)
        .join("AC")
        .to_string_lossy()
        .to_string();
    let home = paths::normalize_dos_lexical(&home).unwrap_or(home);

    let policy = Policy::compile(profile.clone(), profile_name.clone(), &workspace, &home)
        .map_err(|e| (err::INVALID_PARAMS, e))?;
    let policy = Arc::new(policy);

    // The inner broker of a session host works on roots the outer one checked.
    let limit = profile.filesystem.max_tree_entries;
    if limit > 0 && !broker.inner.load(Ordering::SeqCst) {
        let roots = granted_roots(&policy, host_kind, &workspace);
        let too_big = tokio::task::spawn_blocking(move || root_over_limit(&roots, limit))
            .await
            .map_err(|e| (err::INTERNAL_ERROR, format!("count files: {e}")))?;
        if let Some(root) = too_big {
            return Err((
                err::INVALID_PARAMS,
                format!(
                    "{root} is too large to sandbox: the granted folders hold more than {limit} files and folders, \
                     and lowbox has to change the permissions of each one. Use a narrower folder, such as a single \
                     project, or raise the limit (filesystem.max_tree_entries; 0 turns it off)"
                ),
            ));
        }
    }

    // Save inline policy as its profile file so grants have a stable sibling.
    if let Some(pp) = &profile_path {
        if params.policy.is_some() && !pp.exists() {
            if let Some(parent) = pp.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Some(text) = &params.policy {
                if let Err(e) = std::fs::write(pp, text) {
                    tracing::warn!(path = %pp.display(), error = %e, "failed to save inline profile");
                }
            }
        }
    }

    if let Some(kind) = host_kind {
        return crate::remote::create_remote_sandbox(
            broker,
            client_id,
            kind,
            profile,
            profile_name,
            profile_path,
            workspace,
            sandbox_name,
            policy,
        )
        .await;
    }

    // Create the AppContainer profile (also used for LPAC and restricted tiers
    // as the sandbox SID).
    let caps = capability_sids(&profile)
        .map_err(|e| (err::INTERNAL_ERROR, format!("capabilities: {e}")))?;
    let sid_buf = if profile.sandbox.tier == Tier::Restricted {
        // CreateRestrictedToken rejects AppContainer/capability SIDs; derive a
        // per-sandbox SID under the user's SID with an extra subauthority.
        restricted_sandbox_sid(&broker.user_sid, &appcontainer_name)
            .map_err(|e| (err::INTERNAL_ERROR, e))?
    } else {
        create_container_profile(&appcontainer_name, &profile, &caps)
            .map_err(|e| (err::INTERNAL_ERROR, format!("CreateAppContainerProfile: {e}")))?
    };
    let container_sid = util::sid_to_string(sid_buf.as_psid())
        .map_err(|e| (err::INTERNAL_ERROR, e))?;

    // An inner broker keeps its session user across sandboxes. A home kept by
    // a previous sandbox with this name is restored before the layout check.
    if broker.inner.load(Ordering::SeqCst) {
        let pointer = broker.kept_homes_dir.join(format!("{appcontainer_name}.ptr"));
        if let Ok(id) = std::fs::read_to_string(&pointer) {
            let src = broker.kept_homes_dir.join(id.trim()).join("AC");
            if src.is_dir() {
                if std::fs::rename(&src, &home).is_err() {
                    let _ = copy_dir_recursive(&src, std::path::Path::new(&home));
                    let _ = std::fs::remove_dir_all(&src);
                }
            }
            let _ = std::fs::remove_file(&pointer);
        }
    }

    // Ensure the AC home layout exists.
    for sub in ["", "tmp", "Temp", "appdata", "localappdata", "cargo", "npm", "chromium"] {
        let p = if sub.is_empty() {
            PathBuf::from(&home)
        } else {
            PathBuf::from(&home).join(sub)
        };
        let _ = std::fs::create_dir_all(p);
    }

    // Job object.
    let job = match create_job(&policy) {
        Ok(j) => j,
        Err(e) => {
            cleanup_profile(&appcontainer_name, &home, &profile.sandbox.tier, false);
            return Err((err::INTERNAL_ERROR, format!("job object: {e}")));
        }
    };
    let (iocp, iocp_thread) = match create_job_iocp(&job, &sandbox_id, &policy) {
        Ok(x) => x,
        Err(e) => {
            cleanup_profile(&appcontainer_name, &home, &profile.sandbox.tier, false);
            return Err((err::INTERNAL_ERROR, format!("job iocp: {e}")));
        }
    };

    // Private desktop / window station; failure is non-fatal (headless sessions).
    let (desktop, winsta, desktop_name) = match profile.ui.desktop {
        DesktopMode::Inherit => (None, None, None),
        DesktopMode::Private => {
            let name = format!("lowbox-{}", sandbox_id);
            match create_private_desktop(&name, &broker.user_sid, &container_sid) {
                Ok(h) => (Some(h), None, Some(name)),
                Err(e) => {
                    tracing::warn!(error = %e, "CreateDesktop failed; falling back to inherited desktop");
                    (None, None, None)
                }
            }
        }
        DesktopMode::None => {
            match create_private_winsta_desktop(&sandbox_id, &broker.user_sid, &container_sid) {
                Ok((ws, desk, full_name)) => (Some(desk), Some(ws), Some(full_name)),
                Err(e) => {
                    tracing::warn!(error = %e, "private window station creation failed; trying private desktop");
                    let name = format!("lowbox-{}", sandbox_id);
                    match create_private_desktop(&name, &broker.user_sid, &container_sid) {
                        Ok(h) => (Some(h), None, Some(name)),
                        Err(e2) => {
                            tracing::warn!(error = %e2, "CreateDesktop failed; falling back to inherited desktop");
                            (None, None, None)
                        }
                    }
                }
            }
        }
    };

    let hook_pipe = lowbox_proto::hook_pipe_name(&sandbox_id);
    let grants = Arc::new(Grants::load(profile_path.as_deref()));

    let sandbox = Arc::new(Sandbox {
        id: sandbox_id.clone(),
        name: sandbox_name.clone(),
        profile_name: profile_name.clone(),
        profile_path: profile_path.clone(),
        appcontainer_name: appcontainer_name.clone(),
        policy: policy.clone(),
        workspace: workspace.clone(),
        home: home.clone(),
        container_sid: container_sid.clone(),
        sid_buf: sid_buf.clone(),
        tier: profile.sandbox.tier.clone(),
        host: host.clone(),
        owner: client_id,
        job: Mutex::new(Some(job)),
        iocp: Mutex::new(Some(iocp)),
        iocp_thread: Mutex::new(Some(iocp_thread)),
        desktop: Mutex::new(desktop),
        winsta: Mutex::new(winsta),
        desktop_name,
        hook_pipe: hook_pipe.clone(),
        hook_task: Mutex::new(None),
        frames: Default::default(),
        refused_probes: Default::default(),
        grants,
        wfp_guard: Mutex::new(None),
        proxy_port: AtomicU16::new(0),
        proxy_task: Mutex::new(None),
        limit_hit: AtomicBool::new(false),
        state: Mutex::new("running".into()),
        broker: Arc::downgrade(broker),
        remote: None,
    });

    // Per-sandbox loopback proxy when network is in play.
    let needs_proxy = (policy.profile.network.mode == profile::NetworkMode::Filtered
        && sandbox.tier != Tier::Restricted)
        || (policy.profile.network.mode != profile::NetworkMode::None
            && sandbox.tier == Tier::Restricted);
    if needs_proxy {
        match crate::network::start_sandbox_proxy(broker.clone(), sandbox.clone()).await {
            Ok((port, abort)) => {
                sandbox.proxy_port.store(port, Ordering::SeqCst);
                *sandbox.proxy_task.lock().unwrap() = Some(abort);
            }
            Err(e) => {
                let _ = cleanup_partial(broker, &sandbox, false).await;
                return Err((err::INTERNAL_ERROR, format!("proxy: {e}")));
            }
        }
    }

    // Standing filesystem grants (journaled, failures logged; AAC-readable
    // system folders don't need an ACE).
    apply_standing_grants(broker, &sandbox, &policy);

    // Filtered network: WFP filters installed through lowbox-priv.
    if policy.profile.network.mode == profile::NetworkMode::Filtered && sandbox.tier != Tier::Restricted {
        let Some(port) = sandbox.proxy_port_opt() else {
            let _ = cleanup_partial(broker, &sandbox, false).await;
            return Err((err::INTERNAL_ERROR, "proxy is not running".into()));
        };
        match broker.wfp.add_filters(
            &container_sid,
            port,
            &policy.profile.network.loopback_ports,
        ) {
            Ok(g) => {
                *sandbox.wfp_guard.lock().unwrap() = Some(g);
            }
            Err(e) => {
                let _ = cleanup_partial(broker, &sandbox, false).await;
                return Err((
                    err::INTERNAL_ERROR,
                    format!("filtered network requires lowbox-priv: {e}"),
                ));
            }
        }
    }

    broker
        .sandboxes
        .lock()
        .unwrap()
        .insert(sandbox_id.clone(), sandbox.clone());

    // Hook pipe is always available; processes are only injected when the
    // profile/rule says Hook.
    let task = crate::hooks::spawn_hook_server(broker.clone(), sandbox.clone());
    *sandbox.hook_task.lock().unwrap() = Some(task);

    // Re-apply persisted "always" grants for this container SID.
    reapply_always_grants(broker, &sandbox);

    broker.audit(
        Some(&sandbox_id),
        Some(&format!("client:{client_id}")),
        "sandbox_create",
        Some(&workspace),
        None,
        Some("allow"),
        None,
        Some(&format!(
            "profile={} tier={} sid={} host={}",
            profile_name,
            sandbox.tier.as_str(),
            container_sid,
            host
        )),
    );

    Ok(SandboxCreateResult {
        sandbox_id,
        container_sid,
        home,
    })
}

/// Existing directories or files that expanded rules start at, with whether an
/// ACE on each must be inherited.
pub fn standing_roots(patterns: &[String]) -> Vec<(String, bool)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for pattern in patterns {
        if let Some(root) = paths::static_root(pattern) {
            if let Ok(n) = paths::normalize_dos_lexical(&root) {
                let key = paths::match_key(&n);
                if seen.insert(key) && std::path::Path::new(&n).exists() {
                    out.push((n.clone(), paths::is_directory(&n)));
                }
            }
        }
    }
    out
}

/// Whether every AppContainer can already read `root`. LPAC ignores that access.
pub fn containers_can_read(tier: Tier, root: &str, inherit: bool) -> bool {
    tier == Tier::Appcontainer && crate::acl::already_allows(root, &["S-1-15-2-1"], MASK_READ, inherit)
}

/// Whether every signed-in user, such as an MXC session's, can already read `root`.
pub fn users_can_read(root: &str, inherit: bool) -> bool {
    // Authenticated Users, and Users, which contains it.
    crate::acl::already_allows(root, &["S-1-5-11", "S-1-5-32-545"], MASK_READ, inherit)
}

/// Folders whose whole tree gets new permissions when the sandbox is created.
fn granted_roots(
    policy: &Policy,
    host: Option<crate::hosts::HostKind>,
    workspace: &str,
) -> Vec<String> {
    use crate::hosts::HostKind;
    // Other rules name paths inside the guest.
    if matches!(host, Some(kind) if kind != HostKind::MxcSession) {
        return vec![workspace.to_string()];
    }
    let tier = policy.profile.sandbox.tier;
    let mut roots = standing_roots(&policy.expanded_write);
    if tier != Tier::Restricted {
        roots.extend(standing_roots(&policy.expanded_read).into_iter().filter(|(root, inherit)| {
            !containers_can_read(tier, root, *inherit)
                || (host.is_some() && !users_can_read(root, *inherit))
        }));
        roots.extend(standing_roots(&policy.expanded_deny));
    }
    let mut roots: Vec<String> = roots
        .into_iter()
        .filter(|(_, is_dir)| *is_dir)
        .map(|(root, _)| root)
        .collect();
    if host.is_some() {
        roots.push(workspace.to_string());
    }
    roots
}

/// The root at which the entries below `roots` exceed `limit`, if they do.
/// Stops counting there, so a huge tree costs no more than one at the limit.
fn root_over_limit(roots: &[String], limit: u64) -> Option<String> {
    let key = |root: &str| format!("{}\\", paths::match_key(root).trim_end_matches('\\'));
    let mut roots: Vec<(String, &String)> = roots.iter().map(|r| (key(r), r)).collect();
    roots.sort();
    let mut counted: Option<String> = None;
    let mut entries = 0u64;
    for (key, root) in roots {
        // Sorted, so a parent comes right before everything below it.
        if counted.as_deref().is_some_and(|parent| key.starts_with(parent)) {
            continue;
        }
        // Without WRITE_DAC the grant fails at the root and walks nothing.
        if !can_change_dacl(root) {
            continue;
        }
        counted = Some(key);
        let mut pending = vec![PathBuf::from(paths::to_long_path(root))];
        while let Some(dir) = pending.pop() {
            let Ok(children) = std::fs::read_dir(&dir) else {
                continue;
            };
            for child in children.flatten() {
                entries += 1;
                if entries > limit {
                    return Some(root.clone());
                }
                // Links and junctions are not directories here, and not followed.
                if child.file_type().is_ok_and(|t| t.is_dir()) {
                    pending.push(child.path());
                }
            }
        }
    }
    None
}

fn can_change_dacl(path: &str) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, WRITE_DAC};
    std::fs::OpenOptions::new()
        .access_mode(WRITE_DAC)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(paths::to_long_path(path))
        .is_ok()
}

fn apply_standing_grants(broker: &Arc<Broker>, sandbox: &Arc<Sandbox>, policy: &Policy) {
    if sandbox.tier == Tier::Restricted {
        // Restricted tier derives a write-restricted token + Low IL from the
        // user: reads follow the user's ACLs, writes are gated by the Low label
        // (no-write-up) on the granted write roots.
        for (root, inherit) in standing_roots(&policy.expanded_write) {
            if let Err(e) = broker
                .acl
                .apply_low_label(&sandbox.id, &root, inherit, None)
            {
                tracing::warn!(path = %root, error = %e, "standing write root Low label failed");
            }
        }
        return;
    }
    for (root, inherit) in standing_roots(&policy.expanded_read) {
        if containers_can_read(sandbox.tier, &root, inherit) {
            continue;
        }
        if let Err(e) = broker.acl.apply_ace(
            &sandbox.id,
            &root,
            &sandbox.container_sid,
            MASK_READ,
            false,
            inherit,
            None,
        ) {
            tracing::warn!(path = %root, error = %e, "standing read grant ACE failed");
        }
    }
    for (root, inherit) in standing_roots(&policy.expanded_write) {
        if let Err(e) = broker.acl.apply_ace(
            &sandbox.id,
            &root,
            &sandbox.container_sid,
            MASK_WRITE,
            false,
            inherit,
            None,
        ) {
            tracing::warn!(path = %root, error = %e, "standing write grant ACE failed");
        }
        if let Err(e) = broker
            .acl
            .apply_low_label(&sandbox.id, &root, inherit, None)
        {
            tracing::warn!(path = %root, error = %e, "standing write grant Low label failed");
        }
    }
    for (root, inherit) in standing_roots(&policy.expanded_deny) {
        if let Err(e) = broker.acl.apply_ace(
            &sandbox.id,
            &root,
            &sandbox.container_sid,
            MASK_DENY,
            true,
            inherit,
            None,
        ) {
            tracing::warn!(path = %root, error = %e, "standing deny ACE failed");
        }
    }
}

struct CapabilitySid {
    sid: SidBuf,
    /// true when derived via DeriveCapabilitySidsFromName (allocated by the OS)
    owned_by_os: bool,
}

impl Drop for CapabilitySid {
    fn drop(&mut self) {
        if self.owned_by_os {
            // SIDs from DeriveCapabilitySidsFromName are freed with FreeSid.
            unsafe { FreeSid(self.sid.as_psid()) };
        }
    }
}

fn capability_sids(profile: &Profile) -> Result<Vec<CapabilitySid>, String> {
    let mut names: Vec<String> = Vec::new();
    match profile.network.mode {
        profile::NetworkMode::None => {}
        profile::NetworkMode::Filtered => names.push("internetClient".into()),
        profile::NetworkMode::Full => {
            names.push("internetClient".into());
            names.push("privateNetworkClientServer".into());
        }
    }
    for c in &profile.sandbox.capabilities {
        if !names.iter().any(|n| n.eq_ignore_ascii_case(c)) {
            names.push(c.clone());
        }
    }
    let mut out = Vec::new();
    for name in names {
        match known_capability_sid(&name) {
            Some(sid) => out.push(CapabilitySid {
                sid,
                owned_by_os: false,
            }),
            None => {
                let w = wide_null(&name);
                let mut group_sids: *mut windows_sys::Win32::Security::PSID = null_mut();
                let mut group_count: u32 = 0;
                let mut cap_sids: *mut windows_sys::Win32::Security::PSID = null_mut();
                let mut cap_count: u32 = 0;
                let ok = unsafe {
                    DeriveCapabilitySidsFromName(
                        w.as_ptr(),
                        &mut group_sids,
                        &mut group_count,
                        &mut cap_sids,
                        &mut cap_count,
                    )
                };
                if ok == 0 {
                    return Err(format!(
                        "DeriveCapabilitySidsFromName({name}): {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let caps: &[*mut c_void] =
                    unsafe { std::slice::from_raw_parts(cap_sids as *const *mut c_void, cap_count as usize) };
                if caps.is_empty() {
                    unsafe {
                        if !cap_sids.is_null() {
                            LocalFree(cap_sids as *mut c_void);
                        }
                        if !group_sids.is_null() {
                            LocalFree(group_sids as *mut c_void);
                        }
                    }
                    return Err(format!("capability {name} has no SID"));
                }
                let first = caps[0];
                let len = unsafe { windows_sys::Win32::Security::GetLengthSid(first) } as usize;
                let mut bytes = vec![0u8; len];
                unsafe {
                    std::ptr::copy_nonoverlapping(first as *const u8, bytes.as_mut_ptr(), len);
                    for p in caps {
                        FreeSid(*p);
                    }
                    if !cap_sids.is_null() {
                        for i in 0..cap_count as isize {
                            let p = *cap_sids.add(i as usize);
                            let _ = p;
                        }
                        LocalFree(cap_sids as *mut c_void);
                    }
                    if !group_sids.is_null() {
                        for i in 0..group_count as isize {
                            let p = *group_sids.add(i as usize);
                            let _ = p;
                        }
                        LocalFree(group_sids as *mut c_void);
                    }
                }
                out.push(CapabilitySid {
                    sid: SidBuf(bytes),
                    owned_by_os: false,
                });
            }
        }
    }
    Ok(out)
}

fn known_capability_sid(name: &str) -> Option<SidBuf> {
    let s = match name.to_ascii_lowercase().as_str() {
        "internetclient" => "S-1-15-3-1",
        "internetclientserver" => "S-1-15-3-2",
        "privatenetworkclientserver" => "S-1-15-3-3",
        "lpacCryptkeys" | "lpaccryptkeys" => "S-1-15-3-4",
        _ => return None,
    };
    string_to_sid(s).ok()
}

fn create_container_profile(
    appcontainer_name: &str,
    _profile: &Profile,
    caps: &[CapabilitySid],
) -> Result<SidBuf, String> {
    let wname = wide_null(appcontainer_name);
    let wdisplay = wide_null("lowbox sandbox");
    let wdesc = wide_null("lowbox sandboxed process container");
    let mut attrs: Vec<SID_AND_ATTRIBUTES> = caps
        .iter()
        .map(|c| SID_AND_ATTRIBUTES {
            Sid: c.sid.as_psid(),
            Attributes: SE_GROUP_ENABLED as u32,
        })
        .collect();
    unsafe {
        let mut psid: windows_sys::Win32::Security::PSID = null_mut();
        let hr = CreateAppContainerProfile(
            wname.as_ptr(),
            wdisplay.as_ptr(),
            wdesc.as_ptr(),
            if attrs.is_empty() { null() } else { attrs.as_mut_ptr() },
            attrs.len() as u32,
            &mut psid,
        );
        if hr < 0 {
            // HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS) == 0x800700B7
            if hr as u32 == 0x8007_00B7 {
                // Stale profile from a crash: delete and recreate with current caps.
                DeleteAppContainerProfile(wname.as_ptr());
                let hr2 = CreateAppContainerProfile(
                    wname.as_ptr(),
                    wdisplay.as_ptr(),
                    wdesc.as_ptr(),
                    if attrs.is_empty() { null() } else { attrs.as_mut_ptr() },
                    attrs.len() as u32,
                    &mut psid,
                );
                if hr2 < 0 {
                    // Fall back to deriving the SID of the existing profile.
                    let mut derived = null_mut();
                    let hr3 = DeriveAppContainerSidFromAppContainerName(wname.as_ptr(), &mut derived);
                    if hr3 < 0 {
                        return Err(format!("0x{:08x}", hr2 as u32));
                    }
                    psid = derived;
                }
            } else {
                return Err(format!("0x{:08x}: {}", hr as u32, std::io::Error::last_os_error()));
            }
        }
        if psid.is_null() {
            return Err("null SID".into());
        }
        let len = windows_sys::Win32::Security::GetLengthSid(psid) as usize;
        let mut bytes = vec![0u8; len];
        std::ptr::copy_nonoverlapping(psid as *const u8, bytes.as_mut_ptr(), len);
        // Copy before freeing; FreeSid only frees SIDs from Derive/Allocate.
        // CreateAppContainerProfile returns a SID freed with FreeSid.
        FreeSid(psid);
        Ok(SidBuf(bytes))
    }
}

const VULKAN_LAYER: &str = "VK_LAYER_LOWBOX_capture";

/// Writes the loader manifest that makes the hook DLL a Vulkan layer, and
/// returns its directory.
fn write_vulkan_layer(home: &str, hook_dll: &std::path::Path) -> std::io::Result<String> {
    let dir = std::path::Path::new(home).join("vulkan");
    std::fs::create_dir_all(&dir)?;
    let manifest = serde_json::json!({
        "file_format_version": "1.2.0",
        "layer": {
            "name": VULKAN_LAYER,
            "type": "GLOBAL",
            "library_path": hook_dll,
            "api_version": "1.3.0",
            "implementation_version": "1",
            "description": "lowbox frame capture",
        },
    });
    std::fs::write(dir.join("lowbox_capture.json"), manifest.to_string())?;
    Ok(dir.to_string_lossy().into_owned())
}

fn create_job(policy: &Policy) -> Result<OwnedHandle, String> {
    unsafe {
        let job = CreateJobObjectW(null(), null());
        if job.is_null() {
            return Err(format!("CreateJobObjectW: {}", std::io::Error::last_os_error()));
        }
        let job = OwnedHandle(job);
        let p = &policy.profile.process;
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_JOB_MEMORY
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        info.BasicLimitInformation.ActiveProcessLimit = p.max_processes;
        let mem_bytes = p.memory_limit_mb.saturating_mul(1024 * 1024) as usize;
        info.ProcessMemoryLimit = mem_bytes;
        info.JobMemoryLimit = mem_bytes;
        if SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        ) == 0
        {
            return Err(format!(
                "SetInformationJobObject(limits): {}",
                std::io::Error::last_os_error()
            ));
        }
        // CPU hard cap.
        let mut cpu: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = std::mem::zeroed();
        cpu.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        cpu.Anonymous = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 {
            CpuRate: p.cpu_rate_percent.min(100) * 100,
        };
        if SetInformationJobObject(
            job.0,
            JobObjectCpuRateControlInformation,
            &cpu as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
        ) == 0
        {
            tracing::warn!(
                "SetInformationJobObject(cpu rate) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        // UI restrictions.
        let mut ui = JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS;
        match policy.profile.ui.clipboard {
            profile::ClipboardPolicy::None => {
                ui |= JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            }
            profile::ClipboardPolicy::Read => ui |= JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
            profile::ClipboardPolicy::Write => ui |= JOB_OBJECT_UILIMIT_READCLIPBOARD,
            profile::ClipboardPolicy::Both => {}
        }
        let restr = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: ui,
        };
        if SetInformationJobObject(
            job.0,
            JobObjectBasicUIRestrictions,
            &restr as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        ) == 0
        {
            tracing::warn!(
                "SetInformationJobObject(ui) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(job)
    }
}

fn create_job_iocp(
    job: &OwnedHandle,
    sandbox_id: &str,
    _policy: &Policy,
) -> Result<(OwnedHandle, std::thread::JoinHandle<()>), String> {
    unsafe {
        let port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1);
        if port.is_null() {
            return Err(format!("CreateIoCompletionPort: {}", std::io::Error::last_os_error()));
        }
        let port = OwnedHandle(port);
        let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: null_mut(),
            CompletionPort: port.0,
        };
        if SetInformationJobObject(
            job.0,
            JobObjectAssociateCompletionPortInformation,
            &assoc as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
        ) == 0
        {
            return Err(format!(
                "SetInformationJobObject(iocp): {}",
                std::io::Error::last_os_error()
            ));
        }
        let port_raw = port.0 as usize;
        let sid = sandbox_id.to_string();
        // The IOCP thread emits events through the broker via a global registry
        // of weak broker handles keyed by nothing: we capture a Weak<Broker>
        // lookup cell filled by the caller after sandbox creation.
        let handle = std::thread::Builder::new()
            .name(format!("lowbox-iocp-{sandbox_id}"))
            .spawn(move || {
                let port_raw = port_raw as windows_sys::Win32::Foundation::HANDLE;
                loop {
                    let mut bytes = 0u32;
                    let mut key: usize = 0;
                    let mut ov: *mut OVERLAPPED = null_mut();
                    let ok = GetQueuedCompletionStatus(
                        port_raw,
                        &mut bytes,
                        &mut key,
                        &mut ov,
                        60_000,
                    );
                    if ok == 0 && ov.is_null() {
                        // Timeout or port closed: check whether port is still alive.
                        if GetLastError() == 258 {
                            // WAIT_TIMEOUT
                            if let Some(b) = crate::sandbox::lookup_event_bus(&sid) {
                                let _ = &b;
                            }
                            continue;
                        }
                        break;
                    }
                    let pid = ov as usize as u32;
                    if let Some(b) = lookup_event_bus(&sid) {
                        match bytes {
                            JOB_OBJECT_MSG_NEW_PROCESS => {
                                b.emit(
                                    N_SANDBOX_EVENT,
                                    SandboxEvent {
                                        sandbox_id: sid.clone(),
                                        kind: "process_start".into(),
                                        data: serde_json::json!({"pid": pid}),
                                    },
                                );
                            }
                            JOB_OBJECT_MSG_EXIT_PROCESS | JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS => {
                                b.emit(
                                    N_SANDBOX_EVENT,
                                    SandboxEvent {
                                        sandbox_id: sid.clone(),
                                        kind: "process_exit".into(),
                                        data: serde_json::json!({"pid": pid}),
                                    },
                                );
                            }
                            JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT
                            | JOB_OBJECT_MSG_JOB_MEMORY_LIMIT
                            | JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT => {
                                b.set_limit_hit(&sid);
                                b.emit(
                                    N_SANDBOX_EVENT,
                                    SandboxEvent {
                                        sandbox_id: sid.clone(),
                                        kind: "limit_hit".into(),
                                        data: serde_json::json!({"message": limit_message(bytes)}),
                                    },
                                );
                            }
                            JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO => {
                                b.emit(
                                    N_SANDBOX_EVENT,
                                    SandboxEvent {
                                        sandbox_id: sid.clone(),
                                        kind: "idle".into(),
                                        data: serde_json::json!({}),
                                    },
                                );
                            }
                            _ => {}
                        }
                    }
                }
            })
            .map_err(|e| format!("spawn iocp thread: {e}"))?;
        Ok((port, handle))
    }
}

fn limit_message(msg: u32) -> &'static str {
    match msg {
        JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT => "process memory limit hit",
        JOB_OBJECT_MSG_JOB_MEMORY_LIMIT => "job memory limit hit",
        JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT => "active process limit hit",
        _ => "job limit hit",
    }
}

/// Event-bus registry for the IOCP thread: sandbox_id -> Weak<Broker>.
static EVENT_BUSES: std::sync::LazyLock<Mutex<HashMap<String, Weak<Broker>>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

fn lookup_event_bus(sandbox_id: &str) -> Option<Arc<Broker>> {
    EVENT_BUSES
        .lock()
        .unwrap()
        .get(sandbox_id)
        .and_then(|w| w.upgrade())
}

impl Broker {
    fn set_limit_hit(&self, sandbox_id: &str) {
        if let Some(sb) = self.sandboxes.lock().unwrap().get(sandbox_id).cloned() {
            sb.limit_hit.store(true, Ordering::SeqCst);
        }
    }
}

fn register_event_bus(sandbox_id: &str, broker: &Arc<Broker>) {
    EVENT_BUSES
        .lock()
        .unwrap()
        .insert(sandbox_id.to_string(), Arc::downgrade(broker));
}

fn unregister_event_bus(sandbox_id: &str) {
    EVENT_BUSES.lock().unwrap().remove(sandbox_id);
}

/// Sandbox processes run at Low integrity, so without a Low label the
/// no-write-up policy stops them (and `user32` initialisation) from using the
/// desktop the Medium-integrity broker creates.
fn desktop_sddl(user_sid: &str, container_sid: &str) -> String {
    format!("D:P(A;;GA;;;{user_sid})(A;;GA;;;{container_sid})S:(ML;;NW;;;LW)")
}

fn create_private_desktop(
    name: &str,
    user_sid: &str,
    container_sid: &str,
) -> Result<DesktopHandle, String> {
    let sddl = desktop_sddl(user_sid, container_sid);
    let wsddl = wide_null(&sddl);
    unsafe {
        let mut psd: *mut c_void = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wsddl.as_ptr(),
            SDDL_REVISION_1,
            &mut psd,
            null_mut(),
        ) == 0
        {
            return Err(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW: {}",
                std::io::Error::last_os_error()
            ));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: psd,
            bInheritHandle: 0,
        };
        let wname = wide_null(name);
        let desk = CreateDesktopW(
            wname.as_ptr(),
            null(),
            null(),
            0,
            0x1000_0000, // GENERIC_ALL
            &sa,
        );
        LocalFree(psd);
        if desk.is_null() {
            return Err(format!("CreateDesktopW: {}", std::io::Error::last_os_error()));
        }
        Ok(DesktopHandle(desk))
    }
}

/// Create an isolated window station and a desktop inside it (`ui.desktop =
/// "none"`). Returns (window station handle, desktop handle, "winsta\\desktop").
fn create_private_winsta_desktop(
    sandbox_id: &str,
    user_sid: &str,
    container_sid: &str,
) -> Result<(WindowStationHandle, DesktopHandle, String), String> {
    static WINSTA_LOCK: Mutex<()> = Mutex::new(());
    let sddl = desktop_sddl(user_sid, container_sid);
    let wsddl = wide_null(&sddl);
    let winsta_name = format!("lowboxws-{}", sandbox_id);
    let desktop_name = format!("lowbox-{}", sandbox_id);
    let wwinsta = wide_null(&winsta_name);
    let wdesktop = wide_null(&desktop_name);
    unsafe {
        let mut psd: *mut c_void = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wsddl.as_ptr(),
            SDDL_REVISION_1,
            &mut psd,
            null_mut(),
        ) == 0
        {
            return Err(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW: {}",
                std::io::Error::last_os_error()
            ));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: psd,
            bInheritHandle: 0,
        };
        let mut winsta = CreateWindowStationW(
            wwinsta.as_ptr(),
            0,
            WINSTA_ALL_ACCESS as u32,
            &sa,
        );
        let mut resolved_winsta_name = winsta_name.clone();
        if winsta.is_null() {
            let named_err = std::io::Error::last_os_error();
            // Creating a named window station can be denied by policy (the
            // WindowStations namespace is not user-writable on some systems).
            // Fall back to an unnamed window station and query the generated
            // name so lpDesktop can still reference it.
            winsta = CreateWindowStationW(
                std::ptr::null(),
                0,
                WINSTA_ALL_ACCESS as u32,
                &sa,
            );
            if winsta.is_null() {
                let err = std::io::Error::last_os_error();
                LocalFree(psd);
                return Err(format!(
                    "CreateWindowStationW(named: {named_err}; unnamed: {err})"
                ));
            }
            let mut buf = [0u16; 256];
            let mut needed: u32 = 0;
            if GetUserObjectInformationW(
                winsta,
                UOI_NAME,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * 2) as u32,
                &mut needed,
            ) == 0
            {
                let err = std::io::Error::last_os_error();
                CloseWindowStation(winsta);
                LocalFree(psd);
                return Err(format!("GetUserObjectInformationW(UOI_NAME): {err}"));
            }
            let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            resolved_winsta_name = String::from_utf16_lossy(&buf[..n]);
            if resolved_winsta_name.is_empty() {
                CloseWindowStation(winsta);
                LocalFree(psd);
                return Err("unnamed window station has an empty name".into());
            }
        }
        let ws = WindowStationHandle(winsta);
        let _guard = WINSTA_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let old = GetProcessWindowStation();
        if SetProcessWindowStation(ws.0) == 0 {
            let err = std::io::Error::last_os_error();
            LocalFree(psd);
            return Err(format!("SetProcessWindowStation(new): {err}"));
        }
        let desk = CreateDesktopW(
            wdesktop.as_ptr(),
            null(),
            null(),
            0,
            0x1000_0000, // GENERIC_ALL
            &sa,
        );
        let err = std::io::Error::last_os_error();
        SetProcessWindowStation(old);
        LocalFree(psd);
        if desk.is_null() {
            return Err(format!("CreateDesktopW(window station): {err}"));
        }
        let full = format!("{}\\{}", resolved_winsta_name, desktop_name);
        Ok((ws, DesktopHandle(desk), full))
    }
}

fn cleanup_profile(appcontainer_name: &str, home: &str, tier: &Tier, keep_home: bool) {
    if keep_home {
        return;
    }
    if *tier != Tier::Restricted {
        let w = wide_null(appcontainer_name);
        unsafe {
            DeleteAppContainerProfile(w.as_ptr());
        }
    }
    let _ = std::fs::remove_dir_all(home);
    // Remove the now-empty %LOCALAPPDATA%\Packages\<profile> folder left by
    // the restricted tier's manually created home.
    if let Some(pkg_dir) = std::path::Path::new(home).parent() {
        if pkg_dir.file_name().and_then(|s| s.to_str()) == Some(appcontainer_name) {
            let _ = std::fs::remove_dir(pkg_dir);
        }
    }
}

/// Deterministic per-sandbox SID for the restricted tier:
/// `<current user SID>-<fnv1a(profile name) | 0x80000000>`.
pub fn restricted_sandbox_sid(user_sid: &str, name: &str) -> Result<SidBuf, String> {
    let mut h: u32 = 2166136261;
    for b in name.as_bytes() {
        h ^= *b as u32;
        h = h.wrapping_mul(16777619);
    }
    let rid = 0x8000_0000u32 | (h & 0x7fff_ffff);
    let sid = format!("{}-{}", user_sid.trim_end_matches('-'), rid);
    string_to_sid(&sid)
}

// ---------------------------------------------------------------------------
// exec.start

#[allow(unused_assignments)]
pub async fn start_exec(
    broker: &Arc<Broker>,
    sandbox: &Arc<Sandbox>,
    params: ExecStartParams,
) -> Result<ExecStartResult, (i32, String)> {
    let policy = sandbox.policy.clone();
    let (argv, command_line, program) = match (&params.argv, &params.command_line) {
        (Some(argv), _) if !argv.is_empty() => {
            let cl = join_argv(argv);
            (Some(argv.clone()), cl, Some(argv[0].clone()))
        }
        (_, Some(cmd)) if !cmd.trim().is_empty() => {
            let prog = util::split_command_line(cmd)
                .into_iter()
                .next()
                .unwrap_or_else(|| first_token(cmd));
            (None, cmd.clone(), Some(prog))
        }
        _ => {
            return Err((
                err::INVALID_PARAMS,
                "exec.start needs argv or command_line".into(),
            ))
        }
    };

    // Environment.
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    for k in &policy.profile.env.inherit {
        if let Ok(v) = std::env::var(k) {
            env.insert(k.clone(), v);
        }
    }
    for (k, v) in &policy.profile.env.set {
        env.insert(k.clone(), profile::expand_value(v, &sandbox.workspace, &sandbox.home));
    }
    for (k, v) in &params.env {
        env.insert(k.clone(), v.clone());
    }
    if sandbox.tier != Tier::Restricted {
        // AppContainer/LPAC process creation rewrites LOCALAPPDATA to
        // `<base>\Packages\<appcontainer>\AC` and TEMP/TMP to `<that>\Temp`.
        // Pass the user's LocalAppData base so the redirected paths land on the
        // sandbox home instead of nesting a second Packages directory.
        env.insert(
            "LOCALAPPDATA".into(),
            util::local_app_data().to_string_lossy().to_string(),
        );
        let temp = format!(r"{}\Temp", sandbox.home);
        env.insert("TEMP".into(), temp.clone());
        env.insert("TMP".into(), temp);
    }
    let proxy_mode = (policy.profile.network.mode == profile::NetworkMode::Filtered
        && sandbox.tier != Tier::Restricted)
        || (policy.profile.network.mode != profile::NetworkMode::None
            && sandbox.tier == Tier::Restricted);
    if proxy_mode {
        if let Some(port) = sandbox.proxy_port_opt() {
            let url = format!("http://127.0.0.1:{port}");
            env.insert("HTTP_PROXY".into(), url.clone());
            env.insert("HTTPS_PROXY".into(), url.clone());
            env.insert("ALL_PROXY".into(), url.clone());
            env.insert("http_proxy".into(), url.clone());
            env.insert("https_proxy".into(), url.clone());
            env.insert("all_proxy".into(), url);
        }
    }

    // cwd.
    let cwd = match &params.cwd {
        Some(c) if !c.trim().is_empty() => {
            let expanded = profile::expand_value(c, &sandbox.workspace, &sandbox.home);
            let p = if expanded.len() >= 2 && expanded.as_bytes()[1] == b':' {
                expanded
            } else {
                format!(r"{}\{}", sandbox.workspace, expanded)
            };
            paths::normalize_nt_path(&p).map_err(|e| (err::INVALID_PARAMS, format!("invalid cwd: {e}")))?
        }
        _ => sandbox.workspace.clone(),
    };
    if !paths::is_directory(&cwd) {
        return Err((err::INVALID_PARAMS, format!("cwd does not exist: {cwd}")));
    }

    // Resolve executable for argv launches.
    let path_env = env.get("PATH").cloned().unwrap_or_default();
    let pathext = env
        .get("PATHEXT")
        .cloned()
        .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".into());
    let resolved = program
        .as_deref()
        .and_then(|p| resolve_program(p, &cwd, &path_env, &pathext));
    if argv.is_some() && resolved.is_none() {
        let prog = program.clone().unwrap_or_default();
        return Err((
            err::NOT_FOUND,
            format!("executable not found: {prog} (cwd {cwd}, PATH search)"),
        ));
    }
    let image_for_rules = resolved
        .clone()
        .or_else(|| program.clone())
        .unwrap_or_else(|| command_line.clone());
    let args_for_rules: Vec<String> = match &argv {
        Some(a) => a.iter().skip(1).cloned().collect(),
        None => util::split_command_line(&command_line)
            .into_iter()
            .skip(1)
            .collect(),
    };

    // Injection decision.
    let mut inject = match policy.inject_mode(&image_for_rules, &args_for_rules) {
        InjectMode::Hook => true,
        InjectMode::Skip => false,
    };
    if inject && sandbox.tier == Tier::Restricted {
        inject = false; // restricted tier is a compatibility fallback without hooks
    }
    if inject && !broker.hook_dll.is_file() {
        tracing::warn!(dll = %broker.hook_dll.display(), "hook DLL missing; launching unhooked");
        broker.audit(
            Some(&sandbox.id),
            None,
            "inject_skipped",
            Some(&image_for_rules),
            None,
            None,
            Some("hook_dll_missing"),
            None,
        );
        inject = false;
    }

    // Pipes / ConPTY.
    let use_pty = params.pty.is_some();
    let cols = params.pty.as_ref().map(|p| p.cols).unwrap_or(80);
    let rows = params.pty.as_ref().map(|p| p.rows).unwrap_or(25);
    let mut child_handles: Vec<windows_sys::Win32::Foundation::HANDLE> = Vec::new();
    let mut parent_stdin: Option<OwnedHandle> = None;
    let mut parent_stdout_read: Option<OwnedHandle> = None;
    let mut parent_stderr_read: Option<OwnedHandle> = None;
    let mut hpc: HPCON = 0;
    let mut pty_input_read: Option<OwnedHandle> = None;
    let mut pty_output_write: Option<OwnedHandle> = None;

    let _ = &parent_stderr_read;
    unsafe {
        if use_pty {
            let (in_r, in_w) = create_pipe_raw(false).map_err(|e| (err::INTERNAL_ERROR, format!("CreatePipe(pty in): {e}")))?;
            let (out_r, out_w) = create_pipe_raw(false).map_err(|e| (err::INTERNAL_ERROR, format!("CreatePipe(pty out): {e}")))?;
            let hr = CreatePseudoConsole(
                COORD {
                    X: cols as i16,
                    Y: rows as i16,
                },
                in_r.0,
                out_w.0,
                0,
                &mut hpc,
            );
            if hr < 0 {
                return Err((
                    err::INTERNAL_ERROR,
                    format!("CreatePseudoConsole failed: 0x{:08x}", hr as u32),
                ));
            }
            pty_input_read = Some(in_r);
            pty_output_write = Some(out_w);
            parent_stdin = Some(in_w);
            parent_stdout_read = Some(out_r);
        } else {
            // stdin
            if params.stdin.as_deref() == Some("null") {
                let w = wide_null("NUL");
                let sa = inheritable_sa();
                let h = CreateFileW(
                    w.as_ptr(),
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    &sa,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    null_mut(),
                );
                if h == INVALID_HANDLE_VALUE {
                    return Err((err::INTERNAL_ERROR, format!("open NUL: {}", std::io::Error::last_os_error())));
                }
                SetHandleInformation(h, 1, 1);
                child_handles.push(h);
            } else {
                let (parent, child) = create_child_pipe(false)
                    .map_err(|e| (err::INTERNAL_ERROR, format!("CreatePipe(stdin): {e}")))?;
                // Ownership passes to child_handles, which is closed after launch.
                let raw_child = child.0;
                std::mem::forget(child);
                child_handles.push(raw_child);
                parent_stdin = Some(parent);
            }
            // stdout / stderr
            let (out_r, out_w) = create_child_pipe(true)
                .map_err(|e| (err::INTERNAL_ERROR, format!("CreatePipe(stdout): {e}")))?;
            let raw_out_w = out_w.0;
            std::mem::forget(out_w);
            child_handles.push(raw_out_w);
            parent_stdout_read = Some(out_r);
            let (err_r, err_w) = create_child_pipe(true)
                .map_err(|e| (err::INTERNAL_ERROR, format!("CreatePipe(stderr): {e}")))?;
            let raw_err_w = err_w.0;
            std::mem::forget(err_w);
            child_handles.push(raw_err_w);
            parent_stderr_read = Some(err_r);
        }
    }

    // The startup block travels in the Detours payload; the pipe name is also
    // provided via the environment as a fallback (it carries no secret).
    // Screenshots exist only for sandboxes on an own session's display, and
    // need each GPU program to hand over its frames.
    let capture_frames = inject
        && broker.inner.load(Ordering::SeqCst)
        && sandbox.policy.profile.ui.desktop == DesktopMode::Inherit;
    if inject {
        env.insert("LOWBOX_HOOK_PIPE".into(), sandbox.hook_pipe.clone());
    }
    if capture_frames {
        match write_vulkan_layer(&sandbox.home, &broker.hook_dll) {
            Ok(dir) => {
                env.insert("VK_ADD_LAYER_PATH".into(), dir);
                env.insert("VK_LOADER_LAYERS_ENABLE".into(), VULKAN_LAYER.into());
            }
            Err(e) => tracing::warn!("Vulkan frames will not be captured: {e}"),
        }
    }

    // Environment block.
    let env_block = make_env_block(&env);

    // Command line.
    let mut cmdline_w = wide_null(&command_line);
    let app_w = resolved.as_ref().map(|s| wide_null(s));
    let cwd_w = wide_null(&cwd);

    // STARTUPINFOEXW.
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    let desktop_w = sandbox.desktop_name.as_ref().map(|s| wide_null(s));
    if let Some(d) = &desktop_w {
        si.StartupInfo.lpDesktop = d.as_ptr() as *mut u16;
    }
    if !use_pty && child_handles.len() >= 3 {
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = child_handles[0];
        si.StartupInfo.hStdOutput = child_handles[1];
        si.StartupInfo.hStdError = child_handles[2];
    } else if use_pty {
        // Do not let the broker's own std handles leak into the ConPTY child.
        si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = null_mut();
        si.StartupInfo.hStdOutput = null_mut();
        si.StartupInfo.hStdError = null_mut();
    }

    let mut attr_list = AttributeList::new(6)
        .map_err(|e| (err::INTERNAL_ERROR, format!("attribute list: {e}")))?;
    si.lpAttributeList = attr_list.ptr();

    // Security capabilities for appcontainer / lpac.
    let mut cap_attrs: Vec<SID_AND_ATTRIBUTES> = Vec::new();
    let mut sec_caps: SECURITY_CAPABILITIES = unsafe { std::mem::zeroed() };
    let mut launch_caps: Option<Vec<CapabilitySid>> = None;
    if sandbox.tier != Tier::Restricted {
        // Re-derive capability list for this launch from the profile.
        let caps = capability_sids(&policy.profile).map_err(|e| (err::INTERNAL_ERROR, e))?;
        cap_attrs = caps
            .iter()
            .map(|c| SID_AND_ATTRIBUTES {
                Sid: c.sid.as_psid(),
                Attributes: SE_GROUP_ENABLED as u32,
            })
            .collect();
        sec_caps.AppContainerSid = sandbox.sid_buf.as_psid();
        sec_caps.Capabilities = if cap_attrs.is_empty() {
            null_mut()
        } else {
            cap_attrs.as_mut_ptr()
        };
        sec_caps.CapabilityCount = cap_attrs.len() as u32;
        // Keep capability SIDs alive until CreateProcess has returned.
        launch_caps = Some(caps);
        attr_list
            .update(
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                &sec_caps as *const _ as *const c_void,
                std::mem::size_of::<SECURITY_CAPABILITIES>(),
            )
            .map_err(|e| (err::INTERNAL_ERROR, format!("UpdateProcThreadAttribute(caps): {e}")))?;
        if sandbox.tier == Tier::Lpac {
            let policy_flag: u32 = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
            attr_list
                .update(
                    PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                    &policy_flag as *const _ as *const c_void,
                    std::mem::size_of::<u32>(),
                )
                .map_err(|e| (err::INTERNAL_ERROR, format!("UpdateProcThreadAttribute(lpac): {e}")))?;
        }
        let mut mitigation: u64 = MITIGATION_STRICT_HANDLE_CHECKS;
        if policy.profile.process.disable_win32k {
            mitigation |= MITIGATION_WIN32K_SYSTEM_CALL_DISABLE;
        }
        attr_list
            .update(
                PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                &mitigation as *const _ as *const c_void,
                std::mem::size_of::<u64>(),
            )
            .map_err(|e| (err::INTERNAL_ERROR, format!("UpdateProcThreadAttribute(mitigation): {e}")))?;
    }
    if use_pty {
        let hpc_val = hpc;
        attr_list
            .update(
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                hpc_val as *const c_void,
                std::mem::size_of::<HPCON>(),
            )
            .map_err(|e| (err::INTERNAL_ERROR, format!("UpdateProcThreadAttribute(pty): {e}")))?;
    } else if !child_handles.is_empty() {
        attr_list
            .update(
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                child_handles.as_ptr() as *const c_void,
                child_handles.len() * std::mem::size_of::<windows_sys::Win32::Foundation::HANDLE>(),
            )
            .map_err(|e| (err::INTERNAL_ERROR, format!("UpdateProcThreadAttribute(handles): {e}")))?;
    }

    let mut flags: u32 = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
    if !use_pty {
        flags |= CREATE_NO_WINDOW;
    }
    let inherit = if use_pty { 0 } else { 1 };

    // Launch: hook DLL via Detours, restricted token, or plain CreateProcessW.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let mut injected = false;
    let mut restricted_token: Option<OwnedHandle> = None;
    if sandbox.tier == Tier::Restricted {
        match create_restricted_token(&sandbox.sid_buf) {
            Ok(t) => restricted_token = Some(t),
            Err(e) => {
                let _ = cleanup_exec_handles(
                    &mut parent_stdin,
                    &mut parent_stdout_read,
                    &mut parent_stderr_read,
                    &mut pty_input_read,
                    &mut pty_output_write,
                    hpc,
                    &child_handles,
                );
                return Err((err::INTERNAL_ERROR, format!("restricted token: {e}")));
            }
        }
    }

    let dll_c: Option<CString> = if inject {
        match CString::new(broker.hook_dll.to_string_lossy().as_bytes()) {
            Ok(c) => Some(c),
            Err(_) => {
                let _ = cleanup_exec_handles(
                    &mut parent_stdin,
                    &mut parent_stdout_read,
                    &mut parent_stderr_read,
                    &mut pty_input_read,
                    &mut pty_output_write,
                    hpc,
                    &child_handles,
                );
                return Err((err::INTERNAL_ERROR, "hook DLL path contains NUL".into()));
            }
        }
    } else {
        None
    };
    let launch_res: Result<(), String> = unsafe {
        if let Some(tok) = &restricted_token {
            let ok = CreateProcessAsUserW(
                tok.0,
                app_w.as_ref().map(|w| w.as_ptr()).unwrap_or(null()),
                cmdline_w.as_mut_ptr(),
                null(),
                null(),
                inherit,
                flags,
                env_block.as_ptr() as *const c_void,
                cwd_w.as_ptr(),
                &si.StartupInfo as *const STARTUPINFOW,
                &mut pi,
            );
            if ok != 0 {
                Ok(())
            } else {
                Err(format!(
                    "CreateProcessAsUserW: {}",
                    std::io::Error::last_os_error()
                ))
            }
        } else {
            let ok = CreateProcessW(
                app_w.as_ref().map(|w| w.as_ptr()).unwrap_or(null()),
                cmdline_w.as_mut_ptr(),
                null(),
                null(),
                inherit,
                flags,
                env_block.as_ptr() as *const c_void,
                cwd_w.as_ptr(),
                &si.StartupInfo as *const STARTUPINFOW,
                &mut pi,
            );
            if ok != 0 {
                Ok(())
            } else {
                Err(format!("CreateProcessW: {}", std::io::Error::last_os_error()))
            }
        }
    };
    if let (Ok(()), Some(dll)) = (&launch_res, &dll_c) {
        // The process is still suspended. Without the DLL it runs unhooked.
        match unsafe { lowbox_inject::attach_dll(pi.hProcess, dll) } {
            Ok(()) => injected = true,
            Err(e) => broker.audit(
                Some(&sandbox.id),
                None,
                "inject_skipped",
                Some(&image_for_rules),
                None,
                None,
                Some("detours_failed"),
                Some(&e.to_string()),
            ),
        }
    }

    drop(attr_list);
    drop(launch_caps);
    for h in &child_handles {
        // Close child-side handles now that the child has its own copies.
        unsafe { CloseHandle(*h) };
    }
    if let Err(e) = launch_res {
        let _ = cleanup_exec_handles(
            &mut parent_stdin,
            &mut parent_stdout_read,
            &mut parent_stderr_read,
            &mut pty_input_read,
            &mut pty_output_write,
            hpc,
            &[],
        );
        return Err((err::INTERNAL_ERROR, e));
    }
    // Close pty-side handles we passed to CreatePseudoConsole.
    drop(pty_input_read.take());
    drop(pty_output_write.take());

    // Startup block payload written into the suspended process before its
    // first instruction (hook DLL reads it in DllMain).
    let enforce_roots = if std::env::var("LOWBOX_HOST_FORCE_ROOTS").ok().as_deref() == Some("1") {
        vec![sandbox.workspace.clone(), sandbox.home.clone()]
    } else {
        Vec::new()
    };
    let block = lowbox_proto::hook::encode_startup_block(
        &sandbox.id,
        &sandbox.hook_pipe,
        &broker.user_sid,
        &sandbox.policy.expanded_deny,
        &sandbox.policy.expanded_registry_deny,
        &enforce_roots,
        capture_frames,
    );
    if injected {
        let g = lowbox_proto::hook::PAYLOAD_GUID;
        let guid = detours_sys::_GUID {
            Data1: g.0,
            Data2: g.1,
            Data3: g.2,
            Data4: g.3,
        };
        let ok = unsafe {
            detours_sys::DetourCopyPayloadToProcess(
                pi.hProcess,
                &guid,
                block.as_ptr() as *mut c_void,
                (block.len() * 2) as u32,
            )
        };
        if ok == 0 {
            tracing::warn!("DetourCopyPayloadToProcess failed; hook will run without startup block");
        }
    }

    // Assign to the sandbox job before resuming.
    let assign_ok = {
        let job = sandbox.job.lock().unwrap();
        match job.as_ref() {
            Some(j) => unsafe { AssignProcessToJobObject(j.0, pi.hProcess) },
            None => 0,
        }
    };
    if assign_ok == 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        drop(restricted_token);
        return Err((
            err::INTERNAL_ERROR,
            format!("AssignProcessToJobObject failed: {err}"),
        ));
    }

    register_event_bus(&sandbox.id, broker);
    let _ = injected;

    // Resume.
    let resumed = unsafe { ResumeThread(pi.hThread) };
    unsafe { CloseHandle(pi.hThread) };
    if resumed == u32::MAX {
        let err = std::io::Error::last_os_error();
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
        }
        return Err((err::INTERNAL_ERROR, format!("ResumeThread failed: {err}")));
    }
    drop(restricted_token);

    // Build the Exec object.
    let exec_id = util::random_id("ex");
    let process = Arc::new(OwnedHandle(pi.hProcess));
    let (exit_tx, _exit_rx) = tokio::sync::watch::channel(None);
    let exec = Arc::new(Exec {
        id: exec_id.clone(),
        sandbox_id: sandbox.id.clone(),
        pid: pi.dwProcessId,
        image: image_for_rules.clone(),
        tag: params.tag.clone(),
        process: process.clone(),
        stdin: Mutex::new(parent_stdin.take()),
        pty: Mutex::new(if use_pty { Some(hpc) } else { None }),
        readers: Mutex::new(Vec::new()),
        exit_tx,
        exited: AtomicBool::new(false),
        timeout_hit: AtomicBool::new(false),
        killed: AtomicBool::new(false),
        seq: AtomicU64::new(0),
        broker: Arc::downgrade(broker),
        start: std::time::Instant::now(),
        learn: params.learn,
        learn_log: Mutex::new(Vec::new()),
    });

    // Reader threads.
    if use_pty {
        if let Some(out) = parent_stdout_read.take() {
            let e = exec.clone();
            let b = Arc::downgrade(broker);
            let id = exec_id.clone();
            let h = std::thread::Builder::new()
                .name(format!("lowbox-pty-{exec_id}"))
                .spawn(move || read_loop(out, e, b, id, "pty"))
                .map_err(|e| (err::INTERNAL_ERROR, format!("spawn reader: {e}")))?;
            exec.readers.lock().unwrap().push(h);
        }
    } else {
        if let Some(out) = parent_stdout_read.take() {
            let e = exec.clone();
            let b = Arc::downgrade(broker);
            let id = exec_id.clone();
            let h = std::thread::Builder::new()
                .name(format!("lowbox-out-{exec_id}"))
                .spawn(move || read_loop(out, e, b, id, "stdout"))
                .map_err(|e| (err::INTERNAL_ERROR, format!("spawn reader: {e}")))?;
            exec.readers.lock().unwrap().push(h);
        }
        if let Some(errp) = parent_stderr_read.take() {
            let e = exec.clone();
            let b = Arc::downgrade(broker);
            let id = exec_id.clone();
            let h = std::thread::Builder::new()
                .name(format!("lowbox-err-{exec_id}"))
                .spawn(move || read_loop(errp, e, b, id, "stderr"))
                .map_err(|e| (err::INTERNAL_ERROR, format!("spawn reader: {e}")))?;
            exec.readers.lock().unwrap().push(h);
        }
    }
    if let Some(exp) = parent_stdout_read.take() {
        drop(exp);
    }
    if let Some(exp) = parent_stderr_read.take() {
        drop(exp);
    }

    broker.execs.lock().unwrap().insert(exec_id.clone(), exec.clone());

    // Wait thread.
    {
        let e = exec.clone();
        let b = Arc::downgrade(broker);
        let sb = Arc::downgrade(sandbox);
        let id = exec_id.clone();
        let use_pty_local = use_pty;
        std::thread::Builder::new()
            .name(format!("lowbox-wait-{exec_id}"))
            .spawn(move || {
                unsafe {
                    WaitForSingleObject(process.0, u32::MAX);
                }
                let mut code = 0u32;
                unsafe {
                    GetExitCodeProcess(process.0, &mut code);
                }
                let mut creation: FILETIME = unsafe { std::mem::zeroed() };
                let mut exit_t: FILETIME = unsafe { std::mem::zeroed() };
                let mut ktime: FILETIME = unsafe { std::mem::zeroed() };
                let mut utime: FILETIME = unsafe { std::mem::zeroed() };
                unsafe {
                    GetProcessTimes(process.0, &mut creation, &mut exit_t, &mut ktime, &mut utime);
                }
                let ft = |f: &FILETIME| -> u64 { ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64 };
                let cpu_ms = (ft(&ktime) + ft(&utime)) / 10_000;
                let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
                pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
                unsafe {
                    GetProcessMemoryInfo(process.0, &mut pmc, pmc.cb);
                }
                let peak_mem_mb = (pmc.PeakWorkingSetSize as u64) / (1024 * 1024);
                // Give ConHost a moment to flush pending VT output, then close
                // ConPTY so the output reader sees EOF and drain it.
                if use_pty_local {
                    std::thread::sleep(Duration::from_millis(300));
                    let hpc_take = e.pty.lock().unwrap().take();
                    if let Some(h) = hpc_take {
                        if h != 0 {
                            unsafe { ClosePseudoConsole(h) };
                        }
                    }
                    let handles: Vec<_> = e.readers.lock().unwrap().drain(..).collect();
                    for h in handles {
                        let _ = h.join();
                    }
                } else {
                    // Queue all output before the exit event. Bounded because a
                    // detached descendant can keep the pipe write ends open.
                    let handles: Vec<_> = e.readers.lock().unwrap().drain(..).collect();
                    let deadline = std::time::Instant::now() + Duration::from_secs(2);
                    while handles.iter().any(|h| !h.is_finished())
                        && std::time::Instant::now() < deadline
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                e.stdin.lock().unwrap().take();
                let reason = if e.timeout_hit.load(Ordering::SeqCst) {
                    "timeout"
                } else if e.killed.load(Ordering::SeqCst) {
                    "killed"
                } else if sb
                    .upgrade()
                    .map(|s| s.limit_hit.load(Ordering::SeqCst))
                    .unwrap_or(false)
                {
                    "job_limit"
                } else {
                    "exited"
                };
                let exit = ExecExit {
                    exec_id: id.clone(),
                    code: code as i32,
                    reason: reason.into(),
                    cpu_ms,
                    peak_mem_mb,
                };
                e.exited.store(true, Ordering::SeqCst);
                e.exit_tx.send_replace(Some(exit.clone()));
                if let Some(b) = b.upgrade() {
                    if e.learn {
                        let log = e.learn_log.lock().unwrap().clone();
                        if !log.is_empty() {
                            b.emit(
                                N_SANDBOX_EVENT,
                                SandboxEvent {
                                    sandbox_id: e.sandbox_id.clone(),
                                    kind: "profile_suggested".into(),
                                    data: serde_json::json!({
                                        "suggested": format!("[filesystem]\n# suggested entries from learning run\n{}", log.join("\n")),
                                        "entries": log.len(),
                                    }),
                                },
                            );
                        }
                    }
                    b.emit(
                        N_EXEC_EXIT,
                        ExecExitEvent {
                            exec_id: id,
                            code: exit.code,
                            reason: exit.reason,
                            cpu_ms: exit.cpu_ms,
                            peak_mem_mb: exit.peak_mem_mb,
                        },
                    );
                }
            })
            .map_err(|e| (err::INTERNAL_ERROR, format!("spawn wait thread: {e}")))?;
    }

    // Timeout killer.
    let timeout_ms = params
        .timeout_ms
        .unwrap_or(policy.profile.process.default_timeout_ms);
    if timeout_ms > 0 {
        let e = exec.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(timeout_ms)).await;
            if !e.exited.load(Ordering::SeqCst) {
                e.timeout_hit.store(true, Ordering::SeqCst);
                let _ = kill_process_tree(e.pid);
            }
        });
    }

    if !params.env.is_empty() {
        let keys: Vec<&str> = params.env.keys().map(|s| s.as_str()).collect();
        broker.audit(
            Some(&sandbox.id),
            None,
            "exec_start_env",
            Some(&exec_id),
            None,
            None,
            None,
            Some(&format!("keys={}", keys.join(","))),
        );
    }

    Ok(ExecStartResult {
        exec_id,
        pid: exec.pid,
    })
}

fn read_loop(
    handle: OwnedHandle,
    exec: Arc<Exec>,
    broker: Weak<Broker>,
    exec_id: String,
    stream: &'static str,
) {
    let mut buf = [0u8; 8192];
    loop {
        let mut n = 0u32;
        let ok = unsafe {
            ReadFile(
                handle.0,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut n,
                null_mut(),
            )
        };
        if ok == 0 || n == 0 {
            break;
        }
        let seq = exec.seq.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(b) = broker.upgrade() {
            b.emit(
                N_EXEC_OUTPUT,
                ExecOutputEvent {
                    exec_id: exec_id.clone(),
                    stream: stream.into(),
                    data: util::encode_b64(&buf[..n as usize]),
                    seq,
                },
            );
        }
    }
    drop(handle);
}

fn cleanup_exec_handles(
    stdin: &mut Option<OwnedHandle>,
    out: &mut Option<OwnedHandle>,
    err: &mut Option<OwnedHandle>,
    pty_in: &mut Option<OwnedHandle>,
    pty_out: &mut Option<OwnedHandle>,
    hpc: HPCON,
    child_handles: &[windows_sys::Win32::Foundation::HANDLE],
) -> Result<(), String> {
    stdin.take();
    out.take();
    err.take();
    pty_in.take();
    pty_out.take();
    if hpc != 0 {
        unsafe { ClosePseudoConsole(hpc) };
    }
    for h in child_handles {
        unsafe { CloseHandle(*h) };
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// destruction

pub async fn destroy_sandbox(
    broker: &Arc<Broker>,
    sandbox_id: &str,
    keep_home: bool,
) -> Result<Option<PathBuf>, (i32, String)> {
    let sandbox = broker
        .sandboxes
        .lock()
        .unwrap()
        .remove(sandbox_id)
        .ok_or_else(|| (err::NOT_FOUND, format!("unknown sandbox {sandbox_id}")))?;
    *sandbox.state.lock().unwrap() = "destroying".into();

    if let Some(remote) = sandbox.remote.clone() {
        return remote.destroy(broker, &sandbox, keep_home).await;
    }

    // Stop hook pipe server and proxy.
    if let Some(t) = sandbox.hook_task.lock().unwrap().take() {
        t.abort();
    }
    if let Some(t) = sandbox.proxy_task.lock().unwrap().take() {
        t.abort();
    }

    // Kill the whole job and close the job handle (KILL_ON_JOB_CLOSE).
    let job_take = sandbox.job.lock().unwrap().take();
    if let Some(j) = &job_take {
        unsafe {
            TerminateJobObject(j.0, 1);
        }
    }
    // Give wait threads a moment to record exits.
    tokio::time::sleep(Duration::from_millis(50)).await;
    if let Some(j) = job_take {
        drop(j);
    }
    if let Some(port) = sandbox.iocp.lock().unwrap().take() {
        drop(port);
    }
    if let Some(t) = sandbox.iocp_thread.lock().unwrap().take() {
        let _ = t.join();
    }
    // Drop any remaining execs attached to the sandbox.
    {
        let mut execs = broker.execs.lock().unwrap();
        execs.retain(|_, e| e.sandbox_id != sandbox_id);
    }
    unregister_event_bus(sandbox_id);

    // Remove WFP filters (drop closes the priv connection / dynamic session).
    sandbox.wfp_guard.lock().unwrap().take();

    // Remove journaled ACLs/labels.
    let acl_res = broker.acl.remove_sandbox(sandbox_id);
    if let Err(e) = &acl_res {
        tracing::warn!(sandbox = %sandbox_id, error = %e, "ACL cleanup incomplete");
    }

    // Close desktop then its window station.
    sandbox.desktop.lock().unwrap().take();
    sandbox.winsta.lock().unwrap().take();

    // Preserve the home before deleting the profile when keep_home was asked.
    let mut kept: Option<PathBuf> = None;
    let mut keep_err: Option<String> = None;
    if keep_home {
        match export_home(&sandbox.home, &broker.kept_homes_dir, sandbox_id) {
            Ok(path) => {
                if broker.inner.load(Ordering::SeqCst) {
                    let pointer = broker
                        .kept_homes_dir
                        .join(format!("{}.ptr", sandbox.appcontainer_name));
                    let _ = std::fs::write(pointer, sandbox_id);
                }
                kept = Some(path);
            }
            Err(e) => {
                tracing::warn!(sandbox = %sandbox_id, error = %e, "keep_home export failed");
                keep_err = Some(e);
            }
        }
    }

    // Delete the AppContainer profile/home/package folder. The profile is
    // always removed; the preserved home now lives under kept_homes/<id>/AC.
    cleanup_profile(&sandbox.appcontainer_name, &sandbox.home, &sandbox.tier, false);

    broker.audit(
        Some(sandbox_id),
        None,
        "sandbox_destroy",
        Some(&sandbox.workspace),
        None,
        Some("ok"),
        None,
        Some(&format!(
            "keep_home={keep_home} kept={}",
            kept.as_ref().map(|p| p.display().to_string()).unwrap_or_default()
        )),
    );

    if let Some(e) = keep_err {
        return Err((err::INTERNAL_ERROR, format!("keep_home export: {e}")));
    }
    match acl_res {
        Ok(()) => Ok(kept),
        Err(e) => Err((err::INTERNAL_ERROR, format!("ACL cleanup: {e}"))),
    }
}

/// Move (or copy across volumes) the sandbox home to
/// `<kept_homes_dir>/<sandbox_id>/AC`. Returns the kept path.
fn export_home(home: &str, kept_homes_dir: &std::path::Path, sandbox_id: &str) -> Result<PathBuf, String> {
    let dest_root = kept_homes_dir.join(sandbox_id);
    let dest = dest_root.join("AC");
    let _ = std::fs::remove_dir_all(&dest_root);
    std::fs::create_dir_all(&dest_root).map_err(|e| format!("create {}: {e}", dest_root.display()))?;
    if !std::path::Path::new(home).exists() {
        std::fs::create_dir_all(&dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
        return Ok(dest);
    }
    match std::fs::rename(home, &dest) {
        Ok(()) => Ok(dest),
        Err(_) => {
            copy_dir_recursive(std::path::Path::new(home), &dest)?;
            let _ = std::fs::remove_dir_all(home);
            Ok(dest)
        }
    }
}

fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) -> Result<(), String> {
    std::fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    let entries = std::fs::read_dir(src).map_err(|e| format!("read {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ft.is_dir() {
            if ft.is_symlink() {
                continue;
            }
            copy_dir_recursive(&from, &to)?;
        } else if ft.is_file() {
            std::fs::copy(&from, &to)
                .map_err(|e| format!("copy {} -> {}: {e}", from.display(), to.display()))?;
        }
    }
    Ok(())
}

async fn cleanup_partial(
    broker: &Arc<Broker>,
    sandbox: &Arc<Sandbox>,
    keep_home: bool,
) -> Result<(), String> {
    let _ = broker;
    if let Some(j) = sandbox.job.lock().unwrap().take() {
        unsafe {
            TerminateJobObject(j.0, 1);
        }
        drop(j);
    }
    sandbox.iocp.lock().unwrap().take();
    if let Some(t) = sandbox.iocp_thread.lock().unwrap().take() {
        let _ = t.join();
    }
    unregister_event_bus(&sandbox.id);
    sandbox.wfp_guard.lock().unwrap().take();
    if let Some(t) = sandbox.proxy_task.lock().unwrap().take() {
        t.abort();
    }
    let _ = broker.acl.remove_sandbox(&sandbox.id);
    sandbox.desktop.lock().unwrap().take();
    sandbox.winsta.lock().unwrap().take();
    cleanup_profile(&sandbox.appcontainer_name, &sandbox.home, &sandbox.tier, keep_home);
    Ok(())
}

// ---------------------------------------------------------------------------
// helpers

fn join_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|a| quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

fn quote_arg(a: &str) -> String {
    if a.is_empty() {
        return "\"\"".into();
    }
    if !a.contains([' ', '\t', '\n', '\u{0b}', '"']) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    let mut bs = 0usize;
    for ch in a.chars() {
        match ch {
            '\\' => bs += 1,
            '"' => {
                out.extend(std::iter::repeat('\\').take(bs * 2 + 1));
                out.push('"');
                bs = 0;
            }
            c => {
                out.extend(std::iter::repeat('\\').take(bs));
                out.push(c);
                bs = 0;
            }
        }
    }
    out.extend(std::iter::repeat('\\').take(bs * 2));
    out.push('"');
    out
}

fn first_token(cmd: &str) -> String {
    let s = cmd.trim_start();
    if let Some(rest) = s.strip_prefix('"') {
        match rest.find('"') {
            Some(i) => rest[..i].to_string(),
            None => rest.to_string(),
        }
    } else {
        s.split_whitespace().next().unwrap_or("").to_string()
    }
}

/// Resolve an executable against cwd + PATH + PATHEXT without launching.
pub fn resolve_program(program: &str, cwd: &str, path_env: &str, pathext: &str) -> Option<String> {
    let exts: Vec<String> = pathext
        .split(';')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let has_sep = program.contains('\\') || program.contains('/') || program.contains(':');
    let has_ext = std::path::Path::new(program).extension().is_some();
    let try_candidate = |base: &str| -> Option<String> {
        let mut candidates = Vec::new();
        if has_ext {
            candidates.push(base.to_string());
        } else {
            candidates.push(base.to_string());
            for e in &exts {
                if base.to_ascii_lowercase().ends_with(e) {
                    continue;
                }
                candidates.push(format!("{base}{e}"));
            }
        }
        for c in candidates {
            let p = if c.len() >= 2 && c.as_bytes()[1] == b':' {
                c.clone()
            } else if c.starts_with('\\') && !c.starts_with(r"\\") && c.len() > 1 && c.as_bytes()[1] != b'\\' {
                format!("{}\\{}", &cwd[..2], c)
            } else {
                format!("{}\\{}", cwd.trim_end_matches('\\'), c.trim_start_matches('\\'))
            };
            if let Ok(meta) = std::fs::metadata(&p) {
                if meta.is_file() {
                    return Some(paths::normalize_nt_path(&p).unwrap_or(p));
                }
            }
        }
        None
    };
    if has_sep {
        if let Some(p) = try_candidate(program) {
            return Some(p);
        }
        // If program is absolute, our join logic above may have mangled it; retry raw.
        if std::path::Path::new(program).is_absolute() && std::path::Path::new(program).is_file() {
            return Some(paths::normalize_nt_path(program).unwrap_or_else(|_| program.to_string()));
        }
        return None;
    }
    // Bare name: search cwd then PATH entries.
    if let Some(p) = try_candidate(program) {
        return Some(p);
    }
    for dir in path_env.split(';') {
        let d = dir.trim().trim_matches('"');
        if d.is_empty() {
            continue;
        }
        let dir = profile::expand_value(d, cwd, "");
        for e in if has_ext { vec![String::new()] } else { exts.iter().map(|s| s.clone()).collect() } {
            let candidate = format!("{}\\{}{}", dir.trim_end_matches('\\'), program, e);
            if let Ok(meta) = std::fs::metadata(&candidate) {
                if meta.is_file() {
                    return Some(paths::normalize_nt_path(&candidate).unwrap_or(candidate));
                }
            }
        }
    }
    None
}

fn inheritable_sa() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    }
}

unsafe fn create_pipe_raw(inheritable: bool) -> Result<(OwnedHandle, OwnedHandle), std::io::Error> {
    let mut r = null_mut();
    let mut w = null_mut();
    let sa = if inheritable {
        Some(inheritable_sa())
    } else {
        None
    };
    let ok = CreatePipe(
        &mut r,
        &mut w,
        sa.as_ref().map(|s| s as *const _).unwrap_or(null()),
        0,
    );
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if !inheritable {
        // Parent ends must not be inherited by children.
        windows_sys::Win32::Foundation::SetHandleInformation(r, 1, 0);
        windows_sys::Win32::Foundation::SetHandleInformation(w, 1, 0);
    }
    Ok((OwnedHandle(r), OwnedHandle(w)))
}

/// Create an anonymous pipe where only the child end is inheritable.
/// Returns (parent_end, child_end). `child_is_write` selects which end the
/// child holds (true for stdout/stderr, false for stdin).
unsafe fn create_child_pipe(
    child_is_write: bool,
) -> Result<(OwnedHandle, OwnedHandle), std::io::Error> {
    let sa = inheritable_sa();
    let mut r = null_mut();
    let mut w = null_mut();
    if CreatePipe(&mut r, &mut w, &sa, 0) == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let (parent, child) = if child_is_write { (r, w) } else { (w, r) };
    SetHandleInformation(child, 1, 1);
    SetHandleInformation(parent, 1, 0);
    Ok((OwnedHandle(parent), OwnedHandle(child)))
}

fn make_env_block(env: &BTreeMap<String, String>) -> Vec<u16> {
    // Case-insensitive sort, '=' entries first per CreateProcess requirements.
    let mut entries: Vec<(&String, &String)> = env.iter().collect();
    entries.sort_by(|a, b| {
        let ak = a.0.to_ascii_lowercase();
        let bk = b.0.to_ascii_lowercase();
        ak.cmp(&bk)
    });
    let mut out: Vec<u16> = Vec::new();
    for (k, v) in entries {
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            continue;
        }
        out.extend(k.encode_utf16());
        out.push(b'=' as u16);
        out.extend(v.encode_utf16());
        out.push(0);
    }
    if out.is_empty() {
        out.push(0);
    }
    out.push(0);
    out
}

struct AttributeList {
    buf: Vec<u8>,
    count: u32,
    initialized: bool,
}

impl AttributeList {
    fn new(count: u32) -> Result<Self, std::io::Error> {
        let mut size = 0usize;
        unsafe {
            windows_sys::Win32::System::Threading::InitializeProcThreadAttributeList(
                null_mut(),
                count,
                0,
                &mut size,
            );
        }
        if size == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut buf = vec![0u8; size];
        let ok = unsafe {
            windows_sys::Win32::System::Threading::InitializeProcThreadAttributeList(
                buf.as_mut_ptr() as _,
                count,
                0,
                &mut size,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            buf,
            count,
            initialized: true,
        })
    }
    fn ptr(&mut self) -> windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr() as _
    }
    fn update(&mut self, attr: usize, value: *const c_void, size: usize) -> Result<(), std::io::Error> {
        let ok = unsafe {
            UpdateProcThreadAttribute(
                self.ptr(),
                0,
                attr,
                value,
                size,
                null_mut(),
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        if self.initialized {
            unsafe {
                windows_sys::Win32::System::Threading::DeleteProcThreadAttributeList(self.ptr());
            }
        }
        let _ = self.count;
    }
}

fn create_restricted_token(_sandbox_sid: &SidBuf) -> Result<OwnedHandle, String> {
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ALL_ACCESS | windows_sys::Win32::Security::TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return Err(format!("OpenProcessToken: {}", std::io::Error::last_os_error()));
        }
        let token = OwnedHandle(token);

        // Build the restricting SID list from every enabled SID in the user's
        // token (user + groups). With WRITE_RESTRICTED the restricting SIDs are
        // only evaluated for write access; reads behave like the user. Keeping
        // all enabled SIDs in the list ensures system DLLs, the desktop and the
        // user profile remain readable, while the Low mandatory label enforces
        // that writes only reach Low-labelled, explicitly granted paths.
        let mut sids: Vec<SidBuf> = Vec::new();
        for class in [
            windows_sys::Win32::Security::TokenUser,
            windows_sys::Win32::Security::TokenGroups,
        ] {
            let mut needed = 0u32;
            GetTokenInformation(token.0, class, null_mut(), 0, &mut needed);
            if needed == 0 {
                continue;
            }
            let mut buf = vec![0u8; needed as usize];
            if GetTokenInformation(
                token.0,
                class,
                buf.as_mut_ptr() as *mut c_void,
                needed,
                &mut needed,
            ) == 0
            {
                continue;
            }
            let add_sid = |psid: PSID, sids: &mut Vec<SidBuf>| {
                if psid.is_null() {
                    return;
                }
                let len = windows_sys::Win32::Security::GetLengthSid(psid) as usize;
                if len == 0 || len > 1024 {
                    return;
                }
                let mut bytes = vec![0u8; len];
                std::ptr::copy_nonoverlapping(psid as *const u8, bytes.as_mut_ptr(), len);
                sids.push(SidBuf(bytes));
            };
            if class == windows_sys::Win32::Security::TokenUser {
                let tu = &*(buf.as_ptr() as *const windows_sys::Win32::Security::TOKEN_USER);
                add_sid(tu.User.Sid, &mut sids);
            } else {
                let tg = &*(buf.as_ptr() as *const windows_sys::Win32::Security::TOKEN_GROUPS);
                for i in 0..tg.GroupCount as usize {
                    let g = &*tg.Groups.as_ptr().add(i);
                    if g.Attributes & (SE_GROUP_ENABLED as u32) != 0 {
                        add_sid(g.Sid, &mut sids);
                    }
                }
            }
        }
        if sids.is_empty() {
            return Err("no SIDs found in current token".into());
        }
        let mut restrict: Vec<SID_AND_ATTRIBUTES> = sids
            .iter()
            .map(|s| SID_AND_ATTRIBUTES {
                Sid: s.as_psid(),
                Attributes: 0,
            })
            .collect();
        let mut new_token = null_mut();
        if CreateRestrictedToken(
            token.0,
            WRITE_RESTRICTED,
            0,
            null(),
            0,
            null(),
            restrict.len() as u32,
            restrict.as_mut_ptr(),
            &mut new_token,
        ) == 0
        {
            return Err(format!(
                "CreateRestrictedToken: {}",
                std::io::Error::last_os_error()
            ));
        }
        let new_token = OwnedHandle(new_token);
        // Lower the integrity level to Low (no-write-up).
        let low_sid = string_to_sid("S-1-16-4096")?;
        let sia = SID_AND_ATTRIBUTES {
            Sid: low_sid.as_psid(),
            Attributes: 0,
        };
        let size = std::mem::size_of::<SID_AND_ATTRIBUTES>()
            + windows_sys::Win32::Security::GetLengthSid(low_sid.as_psid()) as usize;
        if SetTokenInformation(
            new_token.0,
            TokenIntegrityLevel,
            &sia as *const _ as *const c_void,
            size as u32,
        ) == 0
        {
            return Err(format!(
                "SetTokenInformation(TokenIntegrityLevel): {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(new_token)
    }
}

fn kill_pid(pid: u32) -> Result<(), String> {
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() {
            return Err(format!("OpenProcess({pid}): {}", std::io::Error::last_os_error()));
        }
        let ok = TerminateProcess(h, 1);
        let err = std::io::Error::last_os_error();
        CloseHandle(h);
        if ok == 0 {
            return Err(format!("TerminateProcess({pid}): {err}"));
        }
    }
    Ok(())
}

pub(crate) fn kill_process_tree(root_pid: u32) -> Result<(), String> {
    let procs = snapshot_processes().unwrap_or_default();
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (pid, ppid) in procs {
        children.entry(ppid).or_default().push(pid);
    }
    let mut targets = Vec::new();
    let mut stack = vec![root_pid];
    let mut seen = HashSet::new();
    while let Some(p) = stack.pop() {
        if !seen.insert(p) {
            continue;
        }
        targets.push(p);
        if let Some(kids) = children.get(&p) {
            stack.extend(kids.iter().copied());
        }
    }
    // Kill leaves first, then the root.
    targets.reverse();
    let mut first_err = None;
    for p in targets {
        if let Err(e) = kill_pid(p) {
            if first_err.is_none() {
                first_err = Some(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn snapshot_processes() -> Result<Vec<(u32, u32)>, String> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return Err("CreateToolhelp32Snapshot failed".into());
        }
        let mut out = Vec::new();
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                out.push((pe.th32ProcessID, pe.th32ParentProcessID));
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        Ok(out)
    }
}

/// Look up an image name for a PID (used in approval prompts and events).
pub fn process_image(pid: u32) -> String {
    use windows_sys::Win32::System::Threading::{PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return format!("<pid {pid}>");
        }
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok != 0 {
            from_wide_buf(&buf[..len as usize])
        } else {
            format!("<pid {pid}>")
        }
    }
}

fn _keep_imports() {
    let _ = apply_file_grant_acl;
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_and_join() {
        assert_eq!(quote_arg("cargo"), "cargo");
        assert_eq!(quote_arg("a b"), "\"a b\"");
        assert_eq!(quote_arg("a\"b"), "\"a\\\"b\"");
        assert_eq!(quote_arg("a b\\"), "\"a b\\\\\"");
        assert_eq!(join_argv(&["cmd".into(), "/c".into(), "echo hi".into()]), "cmd /c \"echo hi\"");
    }

    #[test]
    fn oversized_roots_are_found_without_counting_a_folder_twice() {
        let base = std::env::temp_dir().join(util::random_id("lowbox-count"));
        std::fs::create_dir_all(base.join("a").join("b")).unwrap();
        for i in 0..3 {
            std::fs::write(base.join("a").join("b").join(i.to_string()), "").unwrap();
        }
        // 5 entries: a, b and three files.
        let outer = base.to_string_lossy().to_string();
        let nested = base.join("a").to_string_lossy().to_string();
        let roots = [nested, outer.clone(), outer.to_uppercase()];
        assert_eq!(root_over_limit(&roots, 5), None);
        assert!(root_over_limit(&roots, 4).is_some_and(|r| r.eq_ignore_ascii_case(&outer)));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn env_block_sorted_double_nul() {
        let mut m = BTreeMap::new();
        m.insert("b".into(), "2".into());
        m.insert("A".into(), "1".into());
        let w = make_env_block(&m);
        assert_eq!(*w.last().unwrap(), 0);
        assert_eq!(w[w.len() - 2], 0);
        let s = String::from_utf16_lossy(&w).replace('\0', "|");
        assert_eq!(s, "A=1|b=2||");
    }

    #[test]
    fn resolves_program_in_temp() {
        let dir = std::env::temp_dir().join(format!("lowbox-resolve-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("hello.exe");
        std::fs::write(&exe, b"").unwrap();
        let cwd = dir.to_string_lossy().to_string();
        let found = resolve_program("hello", &cwd, "", ".EXE").unwrap();
        assert!(found.to_ascii_lowercase().ends_with("hello.exe"));
        // PATH search.
        let found2 = resolve_program("hello", r"C:\Windows", &cwd, ".EXE").unwrap();
        assert!(found2.to_ascii_lowercase().ends_with("hello.exe"));
        assert!(resolve_program("definitely-not-a-real-tool-xyz", &cwd, "", ".EXE").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
