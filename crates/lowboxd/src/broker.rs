//! Broker state shared by the JSON-RPC server, hook server, approval flow and
//! network proxy.

use lowbox_proto::rpc::*;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::acl::AclManager;
use crate::approvals::ApprovalState;
use crate::grants;
use crate::journal::{AuditEntry, Journal};
use crate::sandbox::{Exec, Sandbox};
use crate::util;
use crate::remote::{
    RemoteExecRef, RemoteGrantRef, RemotePendingApproval, RemoteSession,
};
use crate::wfp::WfpClient;

#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub id: u64,
    pub name: String,
    pub version: u32,
    pub wants_approve: bool,
    pub wants_observe: bool,
    pub tx: tokio::sync::mpsc::UnboundedSender<String>,
}

/// Locate the lowboxd binary to launch inside session hosts. In production
/// this is the running executable; test binaries live in `target/debug/deps`
/// and use the sibling `target/debug/lowboxd.exe`.
fn default_lowboxd_exe() -> PathBuf {
    let Ok(exe) = std::env::current_exe() else {
        return PathBuf::from("lowboxd.exe");
    };
    if exe
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("lowboxd.exe"))
        .unwrap_or(false)
    {
        return exe;
    }
    if let Some(parent) = exe.parent() {
        if parent
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("deps"))
            .unwrap_or(false)
        {
            if let Some(debug_dir) = parent.parent() {
                let candidate = debug_dir.join("lowboxd.exe");
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
        let candidate = parent.join("lowboxd.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    exe
}

/// A stopped MXC session kept after its sandbox was destroyed, so the next
/// sandbox on the same workspace can reuse its Windows user. The account is
/// signed out while idle.
pub struct IdleHost {
    pub host: crate::hosts::StoppedHost,
    pub journal_id: String,
    pub workspace: String,
}

pub struct Broker {
    pub data_dir: PathBuf,
    pub hook_dll: PathBuf,
    pub lowboxd_exe: PathBuf,
    pub kept_homes_dir: PathBuf,
    pub host_config: crate::hosts::HostConfig,
    pub user_sid: String,
    pub acl: AclManager,
    pub events: tokio::sync::broadcast::Sender<Notification>,
    pub sandboxes: Mutex<HashMap<String, Arc<Sandbox>>>,
    pub execs: Mutex<HashMap<String, Arc<Exec>>>,
    pub clients: Mutex<HashMap<u64, ClientInfo>>,
    pub approvals: Mutex<ApprovalState>,
    pub wfp: WfpClient,
    pub proxy_port: AtomicU16,
    pub proxy_task: Mutex<Option<tokio::task::AbortHandle>>,
    pub hosts: Mutex<HashMap<String, Arc<RemoteSession>>>,
    pub idle_hosts: Mutex<Vec<IdleHost>>,
    pub remote_execs: Mutex<HashMap<String, RemoteExecRef>>,
    pub remote_grants: Mutex<HashMap<String, RemoteGrantRef>>,
    pub remote_approvals: Mutex<HashMap<String, RemotePendingApproval>>,
    pub remote_exits_seen: Mutex<HashSet<String>>,
    pub wsb_active: Mutex<Option<String>>,
    pub started: std::time::SystemTime,
    /// This broker runs inside a session host (`--inner`).
    pub inner: AtomicBool,
}

impl Broker {
    pub fn new(data_dir: PathBuf, hook_dll: PathBuf) -> Result<Arc<Self>, String> {
        let lowboxd_exe = default_lowboxd_exe();
        Self::new_with_exe(data_dir, hook_dll, lowboxd_exe)
    }

    pub fn new_with_exe(
        data_dir: PathBuf,
        hook_dll: PathBuf,
        lowboxd_exe: PathBuf,
    ) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(data_dir.join("profiles"))
            .map_err(|e| format!("create data dir: {e}"))?;
        let journal_path = data_dir.join("state.db");
        let journal = Journal::open(&journal_path)?;
        let acl = AclManager::new(journal);
        match acl.recover_startup() {
            Ok(n) if n > 0 => tracing::info!("recovered {n} journal intents from previous run"),
            Ok(_) => {}
            Err(e) => tracing::warn!("startup recovery failed: {e}"),
        }
        let user_sid = util::current_user_sid()?;
        let (events, _) = tokio::sync::broadcast::channel(4096);
        let wfp = WfpClient::new();
        let kept_homes_dir = std::env::var_os("LOWBOX_KEPT_HOMES_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("kept_homes"));
        Ok(Arc::new(Self {
            data_dir,
            hook_dll,
            lowboxd_exe,
            kept_homes_dir,
            host_config: crate::hosts::HostConfig::from_env(),
            user_sid,
            acl,
            events,
            sandboxes: Mutex::new(HashMap::new()),
            execs: Mutex::new(HashMap::new()),
            clients: Mutex::new(HashMap::new()),
            approvals: Mutex::new(ApprovalState::default()),
            wfp,
            proxy_port: AtomicU16::new(0),
            proxy_task: Mutex::new(None),
            hosts: Mutex::new(HashMap::new()),
            idle_hosts: Mutex::new(Vec::new()),
            remote_execs: Mutex::new(HashMap::new()),
            remote_grants: Mutex::new(HashMap::new()),
            remote_approvals: Mutex::new(HashMap::new()),
            remote_exits_seen: Mutex::new(HashSet::new()),
            wsb_active: Mutex::new(None),
            started: std::time::SystemTime::now(),
            inner: AtomicBool::new(false),
        }))
    }

    pub fn emit(&self, method: &str, params: impl Serialize) {
        let _ = self.events.send(Notification::new(method, params));
    }

    pub fn audit(
        &self,
        sandbox_id: Option<&str>,
        actor: Option<&str>,
        action: &str,
        target: Option<&str>,
        access: Option<&str>,
        decision: Option<&str>,
        reason: Option<&str>,
        detail: Option<&str>,
    ) {
        let e = AuditEntry {
            sandbox_id: sandbox_id.map(|s| s.to_string()),
            actor: actor.map(|s| s.to_string()),
            action: action.into(),
            target: target.map(|s| s.to_string()),
            access: access.map(|s| s.to_string()),
            decision: decision.map(|s| s.to_string()),
            reason: reason.map(|s| s.to_string()),
            detail: detail.map(|s| s.to_string()),
        };
        if let Err(err) = self.acl.journal.audit(&e) {
            tracing::warn!("audit write failed: {err}");
        }
    }

    pub fn register_client(&self, info: ClientInfo) {
        self.clients.lock().unwrap().insert(info.id, info);
    }

    pub fn update_client_hello(
        &self,
        id: u64,
        name: &str,
        version: u32,
        wants_approve: bool,
        wants_observe: bool,
    ) {
        if let Some(c) = self.clients.lock().unwrap().get_mut(&id) {
            c.name = name.to_string();
            c.version = version;
            c.wants_approve = wants_approve;
            c.wants_observe = wants_observe;
        }
    }

    pub fn remove_client(&self, id: u64) {
        self.clients.lock().unwrap().remove(&id);
    }

    pub fn next_client_id(&self) -> u64 {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let _ = NEXT;
        // ids only need to be unique within this broker
        NEXT.fetch_add(1, Ordering::SeqCst)
    }

    pub fn client_info(&self, id: u64) -> Option<ClientInfo> {
        self.clients.lock().unwrap().get(&id).cloned()
    }

    pub fn can_see_sandbox(&self, client_id: u64, sandbox_id: &str) -> bool {
        let Some(c) = self.clients.lock().unwrap().get(&client_id).cloned() else {
            return false;
        };
        if c.wants_observe {
            return true;
        }
        let sb = self.sandboxes.lock().unwrap().get(sandbox_id).cloned();
        match sb {
            Some(s) => s.owner == client_id,
            None => false,
        }
    }

    pub fn is_owner(&self, client_id: u64, sandbox_id: &str) -> bool {
        self.sandboxes
            .lock()
            .unwrap()
            .get(sandbox_id)
            .map(|s| s.owner == client_id)
            .unwrap_or(false)
    }

    /// Observe rights allow read-only access to a sandbox; mutations require
    /// ownership.
    pub fn can_control_sandbox(&self, client_id: u64, sandbox_id: &str) -> bool {
        self.is_owner(client_id, sandbox_id)
    }

    /// Number of connected clients that would receive approval requests for a
    /// sandbox (wants approve and owns or observes it).
    pub fn approver_count(&self, sandbox_id: &str) -> usize {
        let owner = self
            .sandboxes
            .lock()
            .unwrap()
            .get(sandbox_id)
            .map(|s| s.owner);
        let clients = self.clients.lock().unwrap();
        clients
            .values()
            .filter(|c| {
                c.wants_approve
                    && match owner {
                        Some(o) => c.id == o || c.wants_observe,
                        None => false,
                    }
            })
            .count()
    }

    pub fn send_to_client(&self, client_id: u64, line: String) {
        if let Some(c) = self.clients.lock().unwrap().get(&client_id) {
            let _ = c.tx.send(line);
        }
    }

    /// True when `client_id` may approve requests for `sandbox_id`: it asked
    /// for `approve` and either owns or observes the sandbox.
    pub fn can_approve_sandbox(&self, client_id: u64, sandbox_id: &str) -> bool {
        let Some(c) = self.client_info(client_id) else {
            return false;
        };
        c.wants_approve && (self.is_owner(client_id, sandbox_id) || c.wants_observe)
    }

    /// Deliver currently pending approval requests to a newly connected
    /// approver that has not been notified about them yet.
    pub fn notify_pending_approvals(&self, client_id: u64) {
        let Some(info) = self.client_info(client_id) else {
            return;
        };
        if !info.wants_approve {
            return;
        }
        let entries: Vec<(String, ApprovalRequestEvent)> = {
            let st = self.approvals.lock().unwrap();
            st.pending
                .iter()
                .map(|(rid, p)| (rid.clone(), crate::approvals::request_event(rid, p)))
                .collect()
        };
        for (rid, ev) in entries {
            if !self.can_approve_sandbox(client_id, &ev.sandbox_id) {
                continue;
            }
            let claimed = {
                let mut st = self.approvals.lock().unwrap();
                match st.pending.get_mut(&rid) {
                    Some(p) if !p.notified_clients.contains(&client_id) => {
                        p.notified_clients.push(client_id);
                        true
                    }
                    _ => false,
                }
            };
            if claimed {
                let line =
                    serde_json::to_string(&Notification::new(N_APPROVAL_REQUEST, &ev))
                        .unwrap_or_default();
                self.send_to_client(client_id, line);
            }
        }
        let remote_entries: Vec<(String, ApprovalRequestEvent)> = self
            .remote_approvals
            .lock()
            .unwrap()
            .iter()
            .map(|(rid, p)| (rid.clone(), p.event.clone()))
            .collect();
        for (rid, ev) in remote_entries {
            if !self.can_approve_sandbox(client_id, &ev.sandbox_id) {
                continue;
            }
            let claimed = {
                let mut map = self.remote_approvals.lock().unwrap();
                match map.get_mut(&rid) {
                    Some(p) if !p.notified_clients.contains(&client_id) => {
                        p.notified_clients.push(client_id);
                        true
                    }
                    _ => false,
                }
            };
            if claimed {
                let line =
                    serde_json::to_string(&Notification::new(N_APPROVAL_REQUEST, &ev))
                        .unwrap_or_default();
                self.send_to_client(client_id, line);
            }
        }
    }

    /// SIDs and names of the agent accounts used by active and idle sessions.
    pub fn live_session_users(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let hosts: Vec<_> = self.hosts.lock().unwrap().values().cloned().collect();
        for host in hosts {
            if let Some(sid) = &host.session_sid {
                out.insert(sid.clone());
            }
            if let Some(user) = host.session_user() {
                out.insert(user.to_ascii_lowercase());
            }
        }
        for idle in self.idle_hosts.lock().unwrap().iter() {
            if let Some(sid) = &idle.host.session_sid {
                out.insert(sid.clone());
            }
            if let Some(user) = &idle.host.session_user {
                out.insert(user.to_ascii_lowercase());
            }
        }
        out
    }

    pub fn rpc_users_list(&self) -> Result<UsersListResult, (i32, String)> {
        let live = self.live_session_users();
        let users = crate::users::list_ephemeral_users(&self.data_dir, Some(&live))
            .map_err(|e| (err::INTERNAL_ERROR, e))?;
        Ok(UsersListResult { users })
    }

    pub async fn rpc_users_prune(
        &self,
        params: UsersPruneParams,
    ) -> Result<UsersPruneResult, (i32, String)> {
        let live = self.live_session_users();
        let exe = self.host_config.mxc_exec.clone();
        let timeout = std::time::Duration::from_millis(self.host_config.op_timeout_ms);
        crate::users::prune_unused_users(
            exe.as_deref(),
            &self.data_dir,
            Some(&live),
            params.dry_run,
            timeout,
        )
        .await
        .map_err(|e| (err::INTERNAL_ERROR, e))
    }

    /// Take the idle MXC session for `workspace`, if one is waiting.
    pub fn take_idle_host(&self, workspace: &str) -> Option<IdleHost> {
        let key = crate::paths::match_key(workspace);
        let mut idle = self.idle_hosts.lock().unwrap();
        let pos = idle
            .iter()
            .position(|h| crate::paths::match_key(&h.workspace) == key)?;
        Some(idle.remove(pos))
    }

    /// Keep a host for reuse. Returns the oldest host when the pool is full.
    pub fn park_idle_host(&self, host: IdleHost) -> Option<IdleHost> {
        let mut idle = self.idle_hosts.lock().unwrap();
        idle.push(host);
        if idle.len() > 2 {
            Some(idle.remove(0))
        } else {
            None
        }
    }

    pub fn sandbox(&self, id: &str) -> Result<Arc<Sandbox>, String> {
        self.sandboxes
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .ok_or_else(|| format!("unknown sandbox {id}"))
    }

    pub fn exec(&self, id: &str) -> Result<Arc<Exec>, String> {
        self.execs
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .ok_or_else(|| format!("unknown exec {id}"))
    }

    pub fn proxy_port(&self) -> Option<u16> {
        let p = self.proxy_port.load(Ordering::SeqCst);
        if p == 0 {
            None
        } else {
            Some(p)
        }
    }

    // -----------------------------------------------------------------------
    // sandbox / exec RPC entry points

    pub async fn rpc_sandbox_create(
        self: &Arc<Self>,
        client_id: u64,
        params: SandboxCreateParams,
    ) -> Result<SandboxCreateResult, (i32, String)> {
        crate::sandbox::create_sandbox(self, client_id, params).await
    }

    pub async fn rpc_sandbox_destroy(
        self: &Arc<Self>,
        client_id: u64,
        params: SandboxDestroyParams,
    ) -> Result<serde_json::Value, (i32, String)> {
        if !self.can_see_sandbox(client_id, &params.sandbox_id) {
            return Err((err::NOT_FOUND, format!("unknown sandbox {}", params.sandbox_id)));
        }
        if !self.can_control_sandbox(client_id, &params.sandbox_id) {
            return Err((err::UNAUTHORIZED, "observer rights are read-only".into()));
        }
        let kept = crate::sandbox::destroy_sandbox(self, &params.sandbox_id, params.keep_home).await?;
        let mut result = serde_json::json!({"ok": true});
        if let Some(path) = kept {
            result["kept_home"] = serde_json::Value::String(path.to_string_lossy().to_string());
        }
        Ok(result)
    }

    pub fn rpc_sandbox_list(&self, client_id: u64) -> SandboxListResult {
        let allow_observe = self
            .client_info(client_id)
            .map(|c| c.wants_observe)
            .unwrap_or(false);
        let execs = self.execs.lock().unwrap();
        let remote_execs = self.remote_execs.lock().unwrap();
        let sandboxes = self.sandboxes.lock().unwrap();
        let mut out = Vec::new();
        for s in sandboxes.values() {
            if !allow_observe && s.owner != client_id {
                continue;
            }
            let exec_count = if s.remote.is_some() {
                remote_execs
                    .values()
                    .filter(|r| r.sandbox_id == s.id && !r.exited.load(Ordering::SeqCst))
                    .count() as u32
            } else {
                execs
                    .values()
                    .filter(|e| e.sandbox_id == s.id && !e.exited.load(Ordering::SeqCst))
                    .count() as u32
            };
            out.push(SandboxInfo {
                sandbox_id: s.id.clone(),
                name: s.name.clone(),
                profile: s.profile_name.clone(),
                tier: s.tier.as_str().into(),
                host: s.host.clone(),
                state: s.state.lock().unwrap().clone(),
                workspace: s.workspace.clone(),
                container_sid: s.container_sid.clone(),
                home: s.home.clone(),
                exec_count,
            });
        }
        out.sort_by(|a, b| a.sandbox_id.cmp(&b.sandbox_id));
        SandboxListResult { sandboxes: out }
    }

    pub async fn rpc_exec_start(
        self: &Arc<Self>,
        client_id: u64,
        params: ExecStartParams,
    ) -> Result<ExecStartResult, (i32, String)> {
        if !self.can_see_sandbox(client_id, &params.sandbox_id) {
            return Err((err::NOT_FOUND, format!("unknown sandbox {}", params.sandbox_id)));
        }
        if !self.can_control_sandbox(client_id, &params.sandbox_id) {
            return Err((err::UNAUTHORIZED, "observer rights are read-only".into()));
        }
        let sandbox = self
            .sandbox(&params.sandbox_id)
            .map_err(|e| (err::NOT_FOUND, e))?;
        if let Some(remote) = sandbox.remote.clone() {
            return self.remote_exec_start(remote, &sandbox, params).await;
        }
        crate::sandbox::start_exec(self, &sandbox, params).await
    }

    async fn remote_exec_start(
        &self,
        remote: Arc<RemoteSession>,
        sandbox: &Arc<Sandbox>,
        mut params: ExecStartParams,
    ) -> Result<ExecStartResult, (i32, String)> {
        params.sandbox_id = remote.inner_sandbox_id.clone();
        if let Some(cwd) = &params.cwd {
            params.cwd = Some(remote.to_inner_path(cwd));
        }
        let inner: ExecStartResult = remote.request(M_EXEC_START, params).await?;
        let outer_exec_id = remote.outer_id(&inner.exec_id);
        let exited = Arc::new(AtomicBool::new(false));
        if self
            .remote_exits_seen
            .lock()
            .unwrap()
            .remove(&outer_exec_id)
        {
            exited.store(true, Ordering::SeqCst);
        }
        self.remote_execs.lock().unwrap().insert(
            outer_exec_id.clone(),
            RemoteExecRef {
                session: remote,
                sandbox_id: sandbox.id.clone(),
                inner_exec_id: inner.exec_id,
                exited,
            },
        );
        Ok(ExecStartResult {
            exec_id: outer_exec_id,
            pid: inner.pid,
        })
    }

    fn remote_exec_for_client(
        &self,
        client_id: u64,
        exec_id: &str,
        control: bool,
    ) -> Result<Option<RemoteExecRef>, (i32, String)> {
        let found = self.remote_execs.lock().unwrap().get(exec_id).cloned();
        let Some(r) = found else {
            return Ok(None);
        };
        if !self.can_see_sandbox(client_id, &r.sandbox_id) {
            return Err((err::NOT_FOUND, format!("unknown exec {exec_id}")));
        }
        if control && !self.can_control_sandbox(client_id, &r.sandbox_id) {
            return Err((err::UNAUTHORIZED, "observer rights are read-only".into()));
        }
        Ok(Some(r))
    }

    pub async fn rpc_exec_write(
        &self,
        client_id: u64,
        p: ExecWriteParams,
    ) -> Result<(), (i32, String)> {
        if let Some(r) = self.remote_exec_for_client(client_id, &p.exec_id, true)? {
            r.session
                .request_raw(
                    M_EXEC_WRITE,
                    ExecWriteParams {
                        exec_id: r.inner_exec_id.clone(),
                        data: p.data,
                    },
                )
                .await?;
            return Ok(());
        }
        let exec = self.exec_for_client(client_id, &p.exec_id, true)?;
        let data = util::decode_b64(&p.data).map_err(|e| (err::INVALID_PARAMS, e))?;
        tokio::task::spawn_blocking(move || exec.write_stdin(&data))
            .await
            .map_err(|e| (err::INTERNAL_ERROR, format!("exec.write task: {e}")))?
            .map_err(|e| (err::INTERNAL_ERROR, e))
    }

    pub async fn rpc_exec_close_stdin(
        &self,
        client_id: u64,
        p: ExecCloseStdinParams,
    ) -> Result<(), (i32, String)> {
        if let Some(r) = self.remote_exec_for_client(client_id, &p.exec_id, true)? {
            r.session
                .request_raw(
                    M_EXEC_CLOSE_STDIN,
                    ExecCloseStdinParams {
                        exec_id: r.inner_exec_id,
                    },
                )
                .await?;
            return Ok(());
        }
        let exec = self.exec_for_client(client_id, &p.exec_id, true)?;
        exec.close_stdin().map_err(|e| (err::INTERNAL_ERROR, e))
    }

    pub async fn rpc_exec_resize(
        &self,
        client_id: u64,
        p: ExecResizeParams,
    ) -> Result<(), (i32, String)> {
        if let Some(r) = self.remote_exec_for_client(client_id, &p.exec_id, true)? {
            r.session
                .request_raw(
                    M_EXEC_RESIZE,
                    ExecResizeParams {
                        exec_id: r.inner_exec_id,
                        cols: p.cols,
                        rows: p.rows,
                    },
                )
                .await?;
            return Ok(());
        }
        let exec = self.exec_for_client(client_id, &p.exec_id, true)?;
        exec.resize(p.cols, p.rows)
            .map_err(|e| (err::INTERNAL_ERROR, e))
    }

    pub async fn rpc_exec_kill(
        &self,
        client_id: u64,
        p: ExecKillParams,
    ) -> Result<(), (i32, String)> {
        if let Some(r) = self.remote_exec_for_client(client_id, &p.exec_id, true)? {
            r.session
                .request_raw(
                    M_EXEC_KILL,
                    ExecKillParams {
                        exec_id: r.inner_exec_id,
                        tree: p.tree,
                    },
                )
                .await?;
            return Ok(());
        }
        let exec = self.exec_for_client(client_id, &p.exec_id, true)?;
        exec.kill(p.tree).map_err(|e| (err::INTERNAL_ERROR, e))
    }

    pub async fn rpc_exec_wait(
        self: &Arc<Self>,
        client_id: u64,
        p: ExecWaitParams,
    ) -> Result<ExecWaitResult, (i32, String)> {
        if let Some(r) = self.remote_exec_for_client(client_id, &p.exec_id, false)? {
            let mut exit: ExecWaitResult = r
                .session
                .request(
                    M_EXEC_WAIT,
                    ExecWaitParams {
                        exec_id: r.inner_exec_id,
                        timeout_ms: p.timeout_ms,
                    },
                )
                .await?;
            exit.exec_id = r.session.outer_id(&exit.exec_id);
            return Ok(exit);
        }
        let exec = self.exec_for_client(client_id, &p.exec_id, false)?;
        let exit = exec.wait_async(p.timeout_ms).await;
        match exit {
            Some(e) => Ok(ExecExit {
                exec_id: e.exec_id,
                code: e.code,
                reason: e.reason,
                cpu_ms: e.cpu_ms,
                peak_mem_mb: e.peak_mem_mb,
            }),
            None => Err((err::CONFLICT, "exec.wait timed out".into())),
        }
    }

    fn exec_for_client(
        &self,
        client_id: u64,
        exec_id: &str,
        control: bool,
    ) -> Result<Arc<Exec>, (i32, String)> {
        let exec = self.exec(exec_id).map_err(|e| (err::NOT_FOUND, e))?;
        if !self.can_see_sandbox(client_id, &exec.sandbox_id) {
            return Err((err::NOT_FOUND, format!("unknown exec {exec_id}")));
        }
        if control && !self.can_control_sandbox(client_id, &exec.sandbox_id) {
            return Err((err::UNAUTHORIZED, "observer rights are read-only".into()));
        }
        Ok(exec)
    }

    // -----------------------------------------------------------------------
    // grants

    pub async fn rpc_grant_list(
        &self,
        client_id: u64,
        p: GrantListParams,
    ) -> Result<GrantListResult, (i32, String)> {
        if !self.can_see_sandbox(client_id, &p.sandbox_id) {
            return Err((err::NOT_FOUND, format!("unknown sandbox {}", p.sandbox_id)));
        }
        let sb = self.sandbox(&p.sandbox_id).map_err(|e| (err::NOT_FOUND, e))?;
        if let Some(remote) = sb.remote.clone() {
            let mut list: GrantListResult = remote
                .request(
                    M_GRANT_LIST,
                    GrantListParams {
                        sandbox_id: remote.inner_sandbox_id.clone(),
                    },
                )
                .await?;
            for g in list.session.iter_mut().chain(list.always.iter_mut()) {
                let inner = g.grant_id.clone();
                g.grant_id = remote.outer_id(&inner);
                g.target = remote.to_outer_path(&g.target);
                self.remote_grants.lock().unwrap().insert(
                    g.grant_id.clone(),
                    RemoteGrantRef {
                        session: remote.clone(),
                        sandbox_id: sb.id.clone(),
                        inner_grant_id: inner,
                    },
                );
            }
            return Ok(list);
        }
        Ok(sb.grants.list_rpc())
    }

    pub async fn rpc_grant_add(
        &self,
        client_id: u64,
        p: GrantAddParams,
    ) -> Result<GrantAddResult, (i32, String)> {
        if !self.can_see_sandbox(client_id, &p.sandbox_id) {
            return Err((err::NOT_FOUND, format!("unknown sandbox {}", p.sandbox_id)));
        }
        if !self.can_control_sandbox(client_id, &p.sandbox_id) {
            return Err((err::UNAUTHORIZED, "observer rights are read-only".into()));
        }
        let sb = self.sandbox(&p.sandbox_id).map_err(|e| (err::NOT_FOUND, e))?;
        if let Some(remote) = sb.remote.clone() {
            let inner_target = if p.kind == "file" {
                remote.to_inner_path(&p.target)
            } else {
                p.target.clone()
            };
            if p.kind == "file"
                && remote.host_kind == crate::hosts::HostKind::MxcSession
            {
                if let Some(sid) = remote.session_sid.as_deref() {
                    if let Err(e) = apply_session_file_ace(
                        self,
                        &remote.journal_id,
                        &p.target,
                        sid,
                        &p.access,
                        p.scope == "always",
                    ) {
                        tracing::warn!(target = %p.target, error = %e, "mxc session grant ACL failed");
                    }
                }
            }
            let inner_req = GrantAddParams {
                sandbox_id: remote.inner_sandbox_id.clone(),
                kind: p.kind.clone(),
                target: inner_target,
                access: p.access.clone(),
                scope: p.scope.clone(),
            };
            let res: GrantAddResult = remote.request(M_GRANT_ADD, inner_req).await?;
            let outer_gid = remote.outer_id(&res.grant_id);
            self.remote_grants.lock().unwrap().insert(
                outer_gid.clone(),
                RemoteGrantRef {
                    session: remote.clone(),
                    sandbox_id: sb.id.clone(),
                    inner_grant_id: res.grant_id,
                },
            );
            if p.scope == "always" {
                if let Err(e) = crate::remote::sync_always_grants(&remote).await {
                    tracing::warn!(error = %e, "failed to mirror always grant");
                }
            }
            return Ok(GrantAddResult { grant_id: outer_gid });
        }
        let by = self
            .client_info(client_id)
            .map(|c| c.name)
            .unwrap_or_else(|| "client".into());
        let target = match p.kind.as_str() {
            "file" => {
                let raw = crate::profile::expand_value(&p.target, &sb.workspace, &sb.home);
                if raw.contains(['*', '?', '[', '{']) {
                    crate::profile::expand_pattern(
                        &p.target,
                        &sb.workspace,
                        &BTreeMap::from([
                            ("WORKSPACE".to_string(), sb.workspace.clone()),
                            ("SANDBOX_HOME".to_string(), sb.home.clone()),
                        ]),
                    )
                    .map_err(|e| (err::INVALID_PARAMS, e))?
                } else {
                    let normalized = crate::paths::normalize_nt_path(&raw)
                        .map_err(|e| (err::INVALID_PARAMS, format!("invalid path: {e}")))?;
                    normalized.replace('\\', "/")
                }
            }
            "network" => {
                let t = p.target.trim().to_ascii_lowercase();
                crate::grants::network_match(&t, &t);
                if !t.contains(':') {
                    return Err((err::INVALID_PARAMS, "network target must be host:port".into()));
                }
                t
            }
            "registry" => {
                let raw = p.target.trim();
                crate::profile::validate_registry_pattern(raw)
                    .map_err(|e| (err::INVALID_PARAMS, e))?;
                raw.replace('/', "\\")
            }
            other => return Err((err::INVALID_PARAMS, format!("invalid grant kind {other}"))),
        };
        if p.kind == "file" && crate::paths::is_protected_grant_target(&target) {
            return Err((
                err::INVALID_PARAMS,
                format!("refusing grant on protected root: {target}"),
            ));
        }
        if p.kind == "registry" && crate::paths::registry_grant_is_protected(&target) {
            return Err((
                err::INVALID_PARAMS,
                format!("refusing registry grant on protected hive root: {target}"),
            ));
        }
        match (p.kind.as_str(), p.access.as_str()) {
            ("file", "read")
            | ("file", "write")
            | ("registry", "read")
            | ("registry", "write")
            | ("network", "connect") => {}
            _ => {
                return Err((
                    err::INVALID_PARAMS,
                    format!("access {} is not valid for kind {}", p.access, p.kind),
                ))
            }
        }
        match p.scope.as_str() {
            "session" => {
                let g = sb.grants.add_session(&p.kind, &target, &p.access, &by);
                Ok(GrantAddResult { grant_id: g.grant_id })
            }
            "always" => {
                let mut journal_ids = Vec::new();
                if p.kind == "file" {
                    match apply_file_grant_acl(self, &sb, &target, &p.access, None) {
                        Ok(ids) => journal_ids = ids,
                        Err(e) => tracing::warn!(error = %e, target = %target, "grant.add: ACL apply failed"),
                    }
                }
                let g = sb
                    .grants
                    .add_always(&p.kind, &target, &p.access, &by, journal_ids.clone())
                    .map_err(|e| (err::INTERNAL_ERROR, e))?;
                // Re-stamp journal rows with the final grant id.
                for id in journal_ids {
                    let _ = self.acl.journal.set_grant_id(id, &g.grant_id);
                }
                Ok(GrantAddResult { grant_id: g.grant_id })
            }
            other => Err((err::INVALID_PARAMS, format!("invalid scope {other}"))),
        }
    }

    pub async fn rpc_grant_revoke(
        &self,
        client_id: u64,
        p: GrantRevokeParams,
    ) -> Result<serde_json::Value, (i32, String)> {
        let cached = self.remote_grants.lock().unwrap().get(&p.grant_id).cloned();
        if let Some(r) = cached {
            if !self.can_see_sandbox(client_id, &r.sandbox_id) {
                return Err((err::NOT_FOUND, format!("unknown grant {}", p.grant_id)));
            }
            if !self.can_control_sandbox(client_id, &r.sandbox_id) {
                return Err((err::UNAUTHORIZED, "observer rights are read-only".into()));
            }
            r.session
                .request_raw(
                    M_GRANT_REVOKE,
                    GrantRevokeParams {
                        grant_id: r.inner_grant_id.clone(),
                    },
                )
                .await?;
            self.remote_grants.lock().unwrap().remove(&p.grant_id);
            if let Err(e) = crate::remote::sync_always_grants(&r.session).await {
                tracing::warn!(error = %e, "failed to mirror grants after revoke");
            }
            return Ok(serde_json::json!({"ok": true}));
        }
        // Fall back to probing remote hosts by resolving prefixed inner ids.
        let remote_sessions: Vec<Arc<RemoteSession>> =
            self.hosts.lock().unwrap().values().cloned().collect();
        for session in remote_sessions {
            if !self.can_see_sandbox(client_id, &session.outer_sandbox_id) {
                continue;
            }
            if !self.can_control_sandbox(client_id, &session.outer_sandbox_id) {
                return Err((err::UNAUTHORIZED, "observer rights are read-only".into()));
            }
            let inner = session.inner_id(&p.grant_id).to_string();
            if inner == p.grant_id {
                continue;
            }
            if session
                .request_raw(
                    M_GRANT_REVOKE,
                    GrantRevokeParams {
                        grant_id: inner.clone(),
                    },
                )
                .await
                .is_ok()
            {
                self.remote_grants
                    .lock()
                    .unwrap()
                    .retain(|_, v| v.inner_grant_id != inner);
                if let Err(e) = crate::remote::sync_always_grants(&session).await {
                    tracing::warn!(error = %e, "failed to mirror grants after revoke");
                }
                return Ok(serde_json::json!({"ok": true}));
            }
        }
        let sandboxes: Vec<Arc<Sandbox>> = self.sandboxes.lock().unwrap().values().cloned().collect();
        for sb in sandboxes {
            if sb.remote.is_some() {
                continue;
            }
            if !self.can_see_sandbox(client_id, &sb.id) {
                continue;
            }
            if !self.can_control_sandbox(client_id, &sb.id) {
                return Err((err::UNAUTHORIZED, "observer rights are read-only".into()));
            }
            let list = sb.grants.list_rpc();
            let exists = list
                .session
                .iter()
                .chain(list.always.iter())
                .any(|g| g.grant_id == p.grant_id);
            if !exists {
                continue;
            }
            let removed = sb.grants.revoke(&p.grant_id);
            if let Some(g) = removed {
                if let Err(e) = self.acl.remove_grant(&g.grant_id) {
                    tracing::warn!(grant = %g.grant_id, error = %e, "failed to remove grant ACL");
                }
                self.audit(
                    Some(&sb.id),
                    Some(&self.client_info(client_id).map(|c| c.name).unwrap_or_default()),
                    "grant_revoke",
                    Some(&g.target),
                    Some(&g.access),
                    Some("revoked"),
                    None,
                    None,
                );
                return Ok(serde_json::json!({"ok": true}));
            }
        }
        Err((err::NOT_FOUND, format!("unknown grant {}", p.grant_id)))
    }

    pub fn rpc_approval_list(
        &self,
        client_id: u64,
        p: ApprovalListParams,
    ) -> Result<ApprovalListResult, (i32, String)> {
        let info = self
            .client_info(client_id)
            .ok_or((err::UNAUTHORIZED, "not hello'd".to_string()))?;
        if !info.wants_approve {
            return Err((err::UNAUTHORIZED, "client did not ask for approve rights".into()));
        }
        let mut candidates: Vec<ApprovalRequestEvent> = {
            let st = self.approvals.lock().unwrap();
            st.pending
                .iter()
                .filter(|(_, pd)| {
                    p.sandbox_id
                        .as_deref()
                        .map(|sid| sid == pd.spec.sandbox_id)
                        .unwrap_or(true)
                })
                .map(|(rid, pd)| crate::approvals::request_event(rid, pd))
                .collect()
        };
        {
            let remote = self.remote_approvals.lock().unwrap();
            for pd in remote.values() {
                if p.sandbox_id
                    .as_deref()
                    .map(|sid| sid == pd.event.sandbox_id)
                    .unwrap_or(true)
                {
                    candidates.push(pd.event.clone());
                }
            }
        }
        let mut requests: Vec<ApprovalRequestEvent> = candidates
            .into_iter()
            .filter(|ev| info.wants_observe || self.is_owner(client_id, &ev.sandbox_id))
            .collect();
        requests.sort_by(|a, b| a.request_id.cmp(&b.request_id));
        Ok(ApprovalListResult { requests })
    }

    pub async fn rpc_approval_respond(
        self: &Arc<Self>,
        client_id: u64,
        p: ApprovalRespondParams,
    ) -> Result<serde_json::Value, (i32, String)> {
        let info = self
            .client_info(client_id)
            .ok_or((err::UNAUTHORIZED, "not hello'd".to_string()))?;
        if !info.wants_approve {
            return Err((err::UNAUTHORIZED, "client did not ask for approve rights".into()));
        }
        let local_sandbox_id = {
            let st = self.approvals.lock().unwrap();
            st.pending
                .get(&p.request_id)
                .map(|pd| pd.spec.sandbox_id.clone())
        };
        if let Some(sandbox_id) = local_sandbox_id {
            let can_approve = self.is_owner(client_id, &sandbox_id)
                || self
                    .client_info(client_id)
                    .map(|c| c.wants_observe)
                    .unwrap_or(false);
            if !can_approve {
                return Err((err::UNAUTHORIZED, "not an approver for this sandbox".into()));
            }
            crate::approvals::resolve_approval(
                self,
                &p.request_id,
                p.decision,
                p.widen_to.as_deref(),
                &info.name,
                None,
            )
            .map_err(|e| (err::INTERNAL_ERROR, e))?;
            return Ok(serde_json::json!({"ok": true}));
        }
        let remote_info = {
            let map = self.remote_approvals.lock().unwrap();
            map.get(&p.request_id).map(|pd| {
                (
                    pd.session.clone(),
                    pd.sandbox_id.clone(),
                    pd.inner_request_id.clone(),
                    pd.event.clone(),
                )
            })
        };
        let Some((session, sandbox_id, inner_request_id, event)) = remote_info else {
            return Err((err::NOT_FOUND, format!("unknown or resolved request {}", p.request_id)));
        };
        let can_approve = self.is_owner(client_id, &sandbox_id)
            || self
                .client_info(client_id)
                .map(|c| c.wants_observe)
                .unwrap_or(false);
        if !can_approve {
            return Err((err::UNAUTHORIZED, "not an approver for this sandbox".into()));
        }
        {
            let mut map = self.remote_approvals.lock().unwrap();
            if let Some(pd) = map.get_mut(&p.request_id) {
                pd.responding_by = Some(info.name.clone());
            }
        }
        // MXC isolation sessions share the machine filesystem but run the
        // inner broker as a separate agent user. The agent user normally lacks
        // WRITE_DAC on user files, so for an approved file path let the outer
        // broker (running as the real user) grant the agent identity the ACL
        // rights it needs to apply the inner AppContainer ACE.
        if session.host_kind == crate::hosts::HostKind::MxcSession
            && matches!(
                p.decision,
                lowbox_proto::rpc::Decision::AllowOnce
                    | lowbox_proto::rpc::Decision::AllowSession
                    | lowbox_proto::rpc::Decision::AllowAlways
            )
            && event.kind == "file"
        {
            if let Some(sid) = session.session_sid.as_deref() {
                let target = p.widen_to.as_deref().unwrap_or(&event.target);
                if let Err(e) = apply_session_file_ace(
                    self,
                    &session.journal_id,
                    target,
                    sid,
                    &event.access,
                    matches!(p.decision, lowbox_proto::rpc::Decision::AllowAlways),
                ) {
                    tracing::warn!(target = %target, sid = %sid, error = %e, "mxc session approval ACL grant failed");
                }
            }
        }
        let widen_inner = p
            .widen_to
            .as_deref()
            .map(|w| session.to_inner_path(w));
        session
            .request_raw(
                M_APPROVAL_RESPOND,
                ApprovalRespondParams {
                    request_id: inner_request_id,
                    decision: p.decision,
                    widen_to: widen_inner,
                },
            )
            .await?;
        Ok(serde_json::json!({"ok": true}))
    }

    pub async fn shutdown(self: &Arc<Self>) {
        let ids: Vec<String> = self.sandboxes.lock().unwrap().keys().cloned().collect();
        for id in ids {
            if let Err(e) = crate::sandbox::destroy_sandbox(self, &id, false).await {
                tracing::warn!(sandbox = %id, error = ?e, "shutdown destroy failed");
            }
        }
        // Active MXC sandboxes park their host above; shut down all idle hosts
        // now that no sandbox will reuse them.
        let idle: Vec<IdleHost> = {
            let mut guard = self.idle_hosts.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        for host in idle {
            let _ = self.acl.remove_sandbox(&host.journal_id);
            host.host.shutdown().await;
        }
        if let Some(abort) = self.proxy_task.lock().unwrap().take() {
            abort.abort();
        }
    }
}

/// Grant the MXC agent identity access to an approved file target and the
/// ancestor directories it needs to traverse. ACEs are non-inheritable so
/// granting on a large directory such as `AppData` never triggers recursive
/// inheritance propagation; the inner broker applies the AppContainer ACE when
/// a persistent grant requires it.
pub(crate) fn apply_session_file_ace(
    broker: &Broker,
    journal_id: &str,
    target_pattern: &str,
    sid: &str,
    access: &str,
    allow_always: bool,
) -> Result<(), String> {
    let (root, is_glob) = if target_pattern.contains(['*', '?', '[', '{']) {
        match crate::paths::static_root(target_pattern) {
            Some(r) => (r, true),
            None => return Err("cannot derive a directory from this glob".into()),
        }
    } else {
        (crate::paths::normalize_dos_lexical(target_pattern)?, false)
    };
    if is_glob && crate::paths::protected_root_name(&root).is_some() {
        return Err(format!("refusing session grant on protected root {root}"));
    }

    // Roots every local user can already traverse. Skip them so we never
    // touch high-traffic trees like C:\ or C:\Users.
    let users_root = std::path::Path::new(&crate::util::user_profile())
        .parent()
        .map(|p| p.to_string_lossy().to_ascii_lowercase());
    let skip_well_known = |p: &str| -> bool {
        if let Some(name) = crate::paths::protected_root_name(p) {
            if name != "%USERPROFILE%" {
                return true;
            }
        }
        if let Some(ur) = &users_root {
            if p.trim_end_matches(['\\', '/']).to_ascii_lowercase() == *ur {
                return true;
            }
        }
        false
    };

    // Traverse-only ACEs on ancestors (non-inheritable). Skip well-known roots
    // the agent identity can already traverse; the user's profile root still
    // needs a traverse ACE to reach an approved path under it.
    if !is_glob {
        let mut ancestors: Vec<String> = Vec::new();
        let mut cur = std::path::Path::new(&root).parent().map(|p| p.to_path_buf());
        while let Some(p) = cur {
            let s = p.to_string_lossy().trim_end_matches(['\\', '/']).to_string();
            if s.is_empty() || s.ends_with(':') {
                break;
            }
            ancestors.push(s);
            cur = p.parent().map(|x| x.to_path_buf());
        }
        ancestors.reverse();
        for anc in ancestors {
            if !std::path::Path::new(&anc).is_dir() {
                continue;
            }
            if skip_well_known(&anc) {
                continue;
            }
            if let Err(e) = broker.acl.apply_ace(
                journal_id,
                &anc,
                sid,
                crate::acl::MASK_SESSION_TRAVERSE,
                false,
                false,
                None,
            ) {
                tracing::debug!(path = %anc, error = %e, "mxc session traverse ACE failed");
            }
        }
    }

    if !std::path::Path::new(&root).exists() {
        // Creating a new file: grant the parent directory enough rights for the
        // agent identity to create the target.
        if let Some(parent) = std::path::Path::new(&root).parent() {
            let parent = parent.to_string_lossy().to_string();
            if crate::paths::protected_root_name(&parent).is_none() {
                broker.acl.apply_ace(
                    journal_id,
                    &parent,
                    sid,
                    if allow_always {
                        crate::acl::MASK_SESSION_HOST
                    } else {
                        crate::acl::MASK_WRITE
                    },
                    false,
                    false,
                    None,
                )?;
                return Ok(());
            }
        }
        return Err(format!("grant path does not exist: {root}"));
    }

    if !is_glob && skip_well_known(&root) {
        return Ok(());
    }
    let is_dir = crate::paths::is_directory(&root);
    let mask = if crate::paths::protected_root_name(&root).is_some() {
        crate::acl::MASK_SESSION_TRAVERSE
    } else if allow_always {
        crate::acl::MASK_SESSION_HOST
    } else if access == "write" {
        crate::acl::MASK_WRITE
    } else {
        crate::acl::MASK_READ
    };
    broker.acl.apply_ace(
        journal_id,
        &root,
        sid,
        mask,
        false,
        is_glob && is_dir,
        None,
    )?;
    Ok(())
}

/// Apply the ACL (+ Low label for writes) for a file grant target on a sandbox.
/// Returns the journal rows created. Targets may be exact paths or globs.
pub fn apply_file_grant_acl(
    broker: &Broker,
    sandbox: &Arc<Sandbox>,
    target_pattern: &str,
    access: &str,
    grant_id: Option<&str>,
) -> Result<Vec<i64>, String> {
    let mut ids = Vec::new();
    let (root, inherit) = if target_pattern.contains(['*', '?', '[', '{']) {
        match crate::paths::static_root(target_pattern) {
            Some(r) => {
                if crate::paths::protected_root_name(&r).is_some() {
                    return Err(format!("refusing grant on protected root {r}"));
                }
                (r, true)
            }
            None => return Err("cannot derive a directory from this glob".into()),
        }
    } else {
        let normalized = crate::paths::normalize_dos_lexical(target_pattern)?;
        if crate::paths::protected_root_name(&normalized).is_some() {
            return Err(format!("refusing grant on protected root {normalized}"));
        }
        let inherit = crate::paths::is_directory(&normalized);
        (normalized, inherit)
    };
    if !std::path::Path::new(&root).exists() {
        return Err(format!("grant path does not exist: {root}"));
    }
    let mask = if access == "write" {
        crate::acl::MASK_WRITE
    } else {
        crate::acl::MASK_READ
    };
    let id = broker.acl.apply_ace(
        &sandbox.id,
        &root,
        &sandbox.container_sid,
        mask,
        false,
        inherit,
        grant_id,
    )?;
    ids.push(id);
    if access == "write" {
        match broker
            .acl
            .apply_low_label(&sandbox.id, &root, inherit, grant_id)
        {
            Ok(lid) => ids.push(lid),
            Err(e) => tracing::warn!(path = %root, error = %e, "failed to set Low mandatory label"),
        }
    }
    Ok(ids)
}

/// Load always grants for a newly created sandbox, re-applying their ACLs and
/// refreshing journal ids in the grants file.
pub fn reapply_always_grants(broker: &Arc<Broker>, sandbox: &Arc<Sandbox>) {
    for g in sandbox.grants.always_grants() {
        if g.kind != "file" {
            continue;
        }
        match apply_file_grant_acl(broker, sandbox, &g.target, &g.access, Some(&g.grant_id)) {
            Ok(ids) => {
                if let Err(e) = sandbox.grants.set_journal_ids(&g.grant_id, ids) {
                    tracing::warn!(grant = %g.grant_id, error = %e, "failed to update grant journal ids");
                }
            }
            Err(e) => {
                tracing::debug!(grant = %g.grant_id, target = %g.target, error = %e, "always grant not re-applied to ACL");
            }
        }
    }
}

/// Helper used by tests and diagnostics to expand a grant target's static root.
#[allow(dead_code)]
pub fn grant_static_root(target: &str) -> Option<String> {
    let _ = grants::grants_path_for;
    crate::paths::static_root(target)
}
