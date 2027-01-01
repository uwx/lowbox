//! Outer-side session-host sandbox: provision a host, create the sandbox on
//! the inner broker, relay RPCs/events/approvals, and tear the host down.

use lowbox_proto::rpc::*;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::broadcast;

use crate::broker::{Broker, ClientInfo};
use crate::grants::{Grants, StoredGrant};
use crate::hosts::{self, HostKind, ProvisionedHost};
use crate::util::SidBuf;
use crate::profile::{Policy, Profile};
use crate::relay::{RelayClient, RelayError};
use crate::sandbox::Sandbox;
use crate::util;

#[derive(Clone)]
pub struct RemoteExecRef {
    pub session: Arc<RemoteSession>,
    pub sandbox_id: String,
    pub inner_exec_id: String,
    pub exited: Arc<AtomicBool>,
}

#[derive(Clone)]
pub struct RemoteGrantRef {
    pub session: Arc<RemoteSession>,
    pub sandbox_id: String,
    pub inner_grant_id: String,
}

pub struct RemotePendingApproval {
    pub session: Arc<RemoteSession>,
    pub sandbox_id: String,
    pub inner_request_id: String,
    pub event: ApprovalRequestEvent,
    pub notified_clients: Vec<u64>,
    pub responding_by: Option<String>,
}

pub struct RemoteSession {
    pub outer_sandbox_id: String,
    pub inner_sandbox_id: String,
    pub host_kind: HostKind,
    pub session_sid: Option<String>,
    pub prefix: &'static str,
    pub client: RelayClient,
    pub profile_path: Option<PathBuf>,
    pub grants: Arc<Grants>,
    pub journal_id: String,
    pub outer_workspace: String,
    pub inner_workspace: String,
    pub host: Mutex<Option<ProvisionedHost>>,
    pub event_task: Mutex<Option<tokio::task::AbortHandle>>,
}

impl RemoteSession {
    pub fn session_user(&self) -> Option<String> {
        self.host
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|h| h.session_user.clone())
    }

    pub fn outer_id(&self, inner: &str) -> String {
        format!("{}{}", self.prefix, inner)
    }

    pub fn inner_id<'a>(&self, id: &'a str) -> &'a str {
        id.strip_prefix(self.prefix).unwrap_or(id)
    }

    /// Translate a host path under the outer workspace to the inner workspace.
    pub fn to_inner_path(&self, input: &str) -> String {
        replace_path_prefix(input, &self.outer_workspace, &self.inner_workspace)
            .unwrap_or_else(|| input.to_string())
    }

    /// Translate an inner workspace path back to the outer host workspace.
    pub fn to_outer_path(&self, input: &str) -> String {
        replace_path_prefix(input, &self.inner_workspace, &self.outer_workspace)
            .unwrap_or_else(|| input.to_string())
    }

    pub async fn request<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: impl serde::Serialize,
    ) -> Result<T, (i32, String)> {
        self.client
            .request(method, params)
            .await
            .map_err(RelayError::into_pair)
    }

    pub async fn request_raw(
        &self,
        method: &str,
        params: impl serde::Serialize,
    ) -> Result<Value, (i32, String)> {
        self.client
            .request_raw(method, params)
            .await
            .map_err(RelayError::into_pair)
    }

    pub async fn destroy(
        self: &Arc<Self>,
        broker: &Arc<Broker>,
        sandbox: &Arc<Sandbox>,
        keep_home: bool,
    ) -> Result<Option<PathBuf>, (i32, String)> {
        // Persist always grants from the inner sandbox before destroying it.
        if let Err(e) = sync_always_grants(self).await {
            tracing::warn!(sandbox = %self.outer_sandbox_id, error = %e, "failed to mirror always grants before destroy");
        }

        let mut kept: Option<PathBuf> = None;
        let mut keep_err: Option<String> = None;
        let inner_destroy = self
            .request_raw(
                M_SANDBOX_DESTROY,
                SandboxDestroyParams {
                    sandbox_id: self.inner_sandbox_id.clone(),
                    keep_home,
                },
            )
            .await;
        match inner_destroy {
            Ok(v) => {
                if keep_home && self.host_kind != HostKind::MxcSession {
                    if let Some(inner_kept) = v.get("kept_home").and_then(|x| x.as_str()) {
                        let mapped = {
                            let guard = self.host.lock().unwrap();
                            guard
                                .as_ref()
                                .and_then(|h| h.map_inner_path_to_host(inner_kept))
                        };
                        if let Some(src) = mapped {
                            let dest = broker
                                .data_dir
                                .join("kept_homes")
                                .join(&self.outer_sandbox_id)
                                .join("AC");
                            match copy_home(&src, &dest) {
                                Ok(()) => kept = Some(dest),
                                Err(e) => keep_err = Some(e),
                            }
                        }
                    }
                }
            }
            Err((code, msg)) => {
                tracing::warn!(
                    sandbox = %self.outer_sandbox_id,
                    code,
                    error = %msg,
                    "inner sandbox.destroy failed; stopping host anyway"
                );
            }
        }

        if let Some(t) = self.event_task.lock().unwrap().take() {
            t.abort();
        }
        let host = self.host.lock().unwrap().take();
        let acl_res: Result<(), String>;
        if let Some(h) = host {
            if self.host_kind == HostKind::MxcSession {
                // Sign out the session and keep the account and its standing
                // root ACEs for the next sandbox; drop only this sandbox's own
                // grants.
                acl_res = broker.acl.remove_sandbox_except_standing(&self.journal_id);
                let stopped = h.stop_for_reuse().await;
                if let Some(evicted) = broker.park_idle_host(crate::broker::IdleHost {
                    host: stopped,
                    journal_id: self.journal_id.clone(),
                    workspace: self.outer_workspace.clone(),
                }) {
                    let b = broker.clone();
                    tokio::spawn(async move {
                        let _ = b.acl.remove_sandbox(&evicted.journal_id);
                        evicted.host.shutdown().await;
                    });
                }
            } else {
                h.shutdown().await;
                acl_res = broker.acl.remove_sandbox(&self.journal_id);
            }
        } else {
            self.client.close();
            acl_res = broker.acl.remove_sandbox(&self.journal_id);
        }
        if let Err(e) = &acl_res {
            tracing::warn!(sandbox = %self.outer_sandbox_id, error = %e, "session-host ACL cleanup incomplete");
        }

        broker.hosts.lock().unwrap().remove(&self.outer_sandbox_id);
        broker
            .remote_execs
            .lock()
            .unwrap()
            .retain(|_, r| r.sandbox_id != self.outer_sandbox_id);
        broker
            .remote_grants
            .lock()
            .unwrap()
            .retain(|_, r| r.sandbox_id != self.outer_sandbox_id);
        broker
            .remote_approvals
            .lock()
            .unwrap()
            .retain(|_, r| r.sandbox_id != self.outer_sandbox_id);
        if self.host_kind == HostKind::WindowsSandbox {
            let mut slot = broker.wsb_active.lock().unwrap();
            if slot.as_deref() == Some(self.journal_id.as_str()) {
                *slot = None;
            }
        }

        broker.audit(
            Some(&self.outer_sandbox_id),
            None,
            "sandbox_destroy",
            Some(&sandbox.workspace),
            None,
            Some("ok"),
            None,
            Some(&format!(
                "host={} inner={} keep_home={keep_home} kept={}",
                self.host_kind.as_str(),
                self.inner_sandbox_id,
                kept.as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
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
}

fn replace_path_prefix(input: &str, from: &str, to: &str) -> Option<String> {
    let from_norm = from.replace('/', "\\");
    let from_trim = from_norm.trim_end_matches('\\');
    if from_trim.is_empty() || from_trim.eq_ignore_ascii_case(to.trim_end_matches(['\\', '/'])) {
        return None;
    }
    let in_norm = input.replace('/', "\\");
    let in_lower = in_norm.to_ascii_lowercase();
    let from_lower = from_trim.to_ascii_lowercase();
    let to_trim = to.replace('/', "\\");
    let to_trim = to_trim.trim_end_matches('\\');
    if in_lower == from_lower {
        return Some(to_trim.to_string());
    }
    let prefix = format!("{from_lower}\\");
    if in_lower.starts_with(&prefix) {
        let rest = &in_norm[from_trim.len()..];
        return Some(format!("{to_trim}{rest}"));
    }
    None
}

fn copy_home(src: &std::path::Path, dest: &std::path::Path) -> Result<(), String> {
    if let Some(root) = dest.parent() {
        let _ = std::fs::remove_dir_all(root);
    }
    std::fs::create_dir_all(dest).map_err(|e| format!("create {}: {e}", dest.display()))?;
    if !src.exists() {
        return Ok(());
    }
    copy_dir_recursive(src, dest)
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

pub async fn create_remote_sandbox(
    broker: &Arc<Broker>,
    client_id: u64,
    kind: HostKind,
    profile: Profile,
    profile_name: String,
    profile_path: Option<PathBuf>,
    outer_workspace: String,
    sandbox_name: String,
    policy: Arc<Policy>,
) -> Result<SandboxCreateResult, (i32, String)> {
    let journal_id = util::random_id("host");
    if kind == HostKind::WindowsSandbox {
        let mut slot = broker.wsb_active.lock().unwrap();
        if slot.is_some() {
            return Err((
                err::CONFLICT,
                "windows-sandbox supports one active instance at a time".into(),
            ));
        }
        *slot = Some(journal_id.clone());
    }
    let res = create_remote_inner(
        broker,
        client_id,
        kind,
        profile,
        profile_name,
        profile_path,
        outer_workspace,
        sandbox_name,
        policy,
        journal_id.clone(),
    )
    .await;
    if res.is_err() {
        if kind == HostKind::WindowsSandbox {
            let mut slot = broker.wsb_active.lock().unwrap();
            if slot.as_deref() == Some(journal_id.as_str()) {
                *slot = None;
            }
        }
    }
    res
}

/// The inner broker runs as the session's own user, which cannot change the DACL
/// of the caller's folders, so the outer broker grants the profile's roots to
/// that user and to its AppContainer. The workspace is granted at provisioning.
fn grant_standing_roots(
    broker: &Broker,
    journal_id: &str,
    policy: &Policy,
    workspace: &str,
    [user, container]: [&str; 2],
) {
    use crate::sandbox::{containers_can_read, users_can_read};
    // Node and others look at each folder on the way to their files. The session's
    // user may do so below `W:\`, but not inside another user's profile.
    for folder in policy.folders_above_granted() {
        let mask = crate::acl::MASK_ATTRIBUTES;
        if !crate::acl::already_allows(&folder, &["S-1-5-11", "S-1-5-32-545"], mask, false) {
            if let Err(e) = broker.acl.apply_ace_standing(journal_id, &folder, user, mask, false, false) {
                tracing::warn!(path = %folder, error = %e, "session folder grant failed");
            }
        }
    }
    let workspace = crate::paths::match_key(workspace);
    let tier = policy.profile.sandbox.tier;
    for (patterns, mask, read) in [
        (&policy.expanded_read, crate::acl::MASK_READ, true),
        (&policy.expanded_write, crate::acl::MASK_WRITE, false),
    ] {
        for (root, inherit) in crate::sandbox::standing_roots(patterns) {
            if crate::paths::match_key(&root) == workspace {
                continue;
            }
            for (sid, redundant) in [
                (user, read && users_can_read(&root, inherit)),
                (container, read && containers_can_read(tier, &root, inherit)),
            ] {
                if redundant {
                    continue;
                }
                if let Err(e) = broker.acl.apply_ace_standing(journal_id, &root, sid, mask, false, inherit) {
                    // Expected under %ProgramFiles%, which every package can already read.
                    tracing::warn!(path = %root, error = %e, "session root grant failed");
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn create_remote_inner(
    broker: &Arc<Broker>,
    client_id: u64,
    kind: HostKind,
    profile: Profile,
    profile_name: String,
    profile_path: Option<PathBuf>,
    outer_workspace: String,
    sandbox_name: String,
    policy: Arc<Policy>,
    journal_id: String,
) -> Result<SandboxCreateResult, (i32, String)> {
    let lowboxd_exe = broker.lowboxd_exe.clone();
    let hook_dll = broker.hook_dll.clone();
    // A destroyed MXC sandbox leaves its session and Windows user alive for the
    // next sandbox on the same workspace, so files that user created stay
    // accessible and the next sandbox does not pay for provisioning.
    let reused = if kind == HostKind::MxcSession {
        broker.take_idle_host(&outer_workspace)
    } else {
        None
    };
    let (host, journal_id) = match reused {
        Some(idle) => {
            let journal_id = idle.journal_id;
            match hosts::resume_mxc_host(broker, idle.host, &lowboxd_exe, &hook_dll).await {
                Ok(h) => (h, journal_id),
                Err(e) => {
                    let _ = broker.acl.remove_sandbox(&journal_id);
                    return Err(e);
                }
            }
        }
        None => {
            let host = match hosts::provision_host(
                broker,
                &journal_id,
                kind,
                &outer_workspace,
                &profile,
                &lowboxd_exe,
                &hook_dll,
            )
            .await
            {
                Ok(h) => h,
                Err(e) => {
                    let _ = broker.acl.remove_sandbox(&journal_id);
                    return Err(e);
                }
            };
            (host, journal_id)
        }
    };
    let inner_workspace = host.inner_workspace.clone();
    let relay_events = host.client.subscribe();
    let inner_profile = match serde_json::to_string(&profile) {
        Ok(s) => s,
        Err(e) => {
            host.shutdown().await;
            broker.acl.remove_sandbox(&journal_id).ok();
            return Err((err::INTERNAL_ERROR, format!("serialize profile: {e}")));
        }
    };
    let sandbox_name_for_sandbox = sandbox_name.clone();
    let inner_create = SandboxCreateParams {
        profile: Some(profile_name.clone()),
        policy: Some(inner_profile),
        workspace: Some(inner_workspace.clone()),
        name: Some(sandbox_name),
        host: Some("local".into()),
    };
    let inner_result: SandboxCreateResult = match host
        .client
        .request(M_SANDBOX_CREATE, &inner_create)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let pair = e.into_pair();
            host.shutdown().await;
            broker.acl.remove_sandbox(&journal_id).ok();
            return Err(pair);
        }
    };
    if kind == HostKind::MxcSession {
        if let Some(sid) = host.session_sid.as_deref() {
            grant_standing_roots(broker, &journal_id, &policy, &outer_workspace, [sid, &inner_result.container_sid]);
        }
    }
    let outer_sandbox_id = format!("{}{}", kind.prefix(), inner_result.sandbox_id);
    let grants = Arc::new(Grants::load(profile_path.as_deref()));
    let session = Arc::new(RemoteSession {
        outer_sandbox_id: outer_sandbox_id.clone(),
        inner_sandbox_id: inner_result.sandbox_id.clone(),
        host_kind: kind,
        session_sid: host.session_sid.clone(),
        prefix: kind.prefix(),
        client: host.client.clone(),
        profile_path: profile_path.clone(),
        grants: grants.clone(),
        journal_id,
        outer_workspace: outer_workspace.clone(),
        inner_workspace,
        host: Mutex::new(Some(host)),
        event_task: Mutex::new(None),
    });
    {
        let weak_b = Arc::downgrade(broker);
        let weak_s = Arc::downgrade(&session);
        let task = tokio::spawn(async move {
            remote_event_loop(weak_b, weak_s, relay_events).await;
        });
        *session.event_task.lock().unwrap() = Some(task.abort_handle());
    }
    broker
        .hosts
        .lock()
        .unwrap()
        .insert(outer_sandbox_id.clone(), session.clone());

    // Replay persisted always grants into the inner sandbox.
    for g in grants.always_grants() {
        if g.kind == "file" && kind == HostKind::MxcSession {
            if let Some(sid) = session.session_sid.as_deref() {
                if let Err(e) = crate::broker::apply_session_file_ace(
                    broker,
                    &session.journal_id,
                    &g.target,
                    sid,
                    &g.access,
                    true,
                ) {
                    tracing::warn!(target = %g.target, error = %e, "mxc session replay ACL failed");
                }
            }
        }
        let target = session.to_inner_path(&g.target);
        let p = GrantAddParams {
            sandbox_id: session.inner_sandbox_id.clone(),
            kind: g.kind.clone(),
            target,
            access: g.access.clone(),
            scope: "always".into(),
        };
        if let Err(e) = session.client.request_raw(M_GRANT_ADD, &p).await {
            tracing::debug!(grant = %g.grant_id, error = %e, "remote always grant replay failed");
        }
    }

    let tier = profile.sandbox.tier.clone();
    let profile_for_audit = profile_name.clone();
    let sandbox = Arc::new(Sandbox {
        id: outer_sandbox_id.clone(),
        name: sandbox_name_for_sandbox,
        profile_name,
        profile_path,
        appcontainer_name: String::new(),
        policy,
        workspace: outer_workspace,
        home: inner_result.home.clone(),
        container_sid: inner_result.container_sid.clone(),
        sid_buf: SidBuf(Vec::new()),
        tier,
        host: kind.as_str().into(),
        owner: client_id,
        job: Mutex::new(None),
        iocp: Mutex::new(None),
        iocp_thread: Mutex::new(None),
        desktop: Mutex::new(None),
        winsta: Mutex::new(None),
        desktop_name: None,
        hook_pipe: String::new(),
        hook_task: Mutex::new(None),
        frames: Default::default(),
        refused_probes: Default::default(),
        grants,
        wfp_guard: Mutex::new(None),
        proxy_port: std::sync::atomic::AtomicU16::new(0),
        proxy_task: Mutex::new(None),
        limit_hit: AtomicBool::new(false),
        state: Mutex::new("running".into()),
        broker: Arc::downgrade(broker),
        remote: Some(session.clone()),
    });
    broker
        .sandboxes
        .lock()
        .unwrap()
        .insert(outer_sandbox_id.clone(), sandbox);
    broker.audit(
        Some(&outer_sandbox_id),
        Some(&format!("client:{client_id}")),
        "sandbox_create",
        Some(&session.outer_workspace),
        None,
        Some("allow"),
        None,
        Some(&format!(
            "profile={} profile_name={} host={} inner={}",
            session
                .profile_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            profile_for_audit,
            kind.as_str(),
            session.inner_sandbox_id
        )),
    );
    Ok(SandboxCreateResult {
        sandbox_id: outer_sandbox_id,
        container_sid: inner_result.container_sid,
        home: inner_result.home,
    })
}

async fn remote_event_loop(
    weak_b: Weak<Broker>,
    weak_s: Weak<RemoteSession>,
    mut rx: broadcast::Receiver<Notification>,
) {
    loop {
        match rx.recv().await {
            Ok(n) => {
                let (Some(b), Some(s)) = (weak_b.upgrade(), weak_s.upgrade()) else {
                    break;
                };
                handle_remote_event(&b, &s, n).await;
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(_) => break,
        }
    }
}

async fn handle_remote_event(broker: &Arc<Broker>, session: &Arc<RemoteSession>, n: Notification) {
    match n.method.as_str() {
        N_APPROVAL_REQUEST => {
            let Ok(inner) = serde_json::from_value::<ApprovalRequestEvent>(n.params.clone()) else {
                return;
            };
            let mut ev = inner.clone();
            ev.request_id = session.outer_id(&inner.request_id);
            ev.sandbox_id = session.outer_sandbox_id.clone();
            if let Some(eid) = &inner.exec_id {
                ev.exec_id = Some(session.outer_id(eid));
            }
            if ev.kind == "file" {
                ev.target = session.to_outer_path(&ev.target);
            }
            let outer_req = ev.request_id.clone();
            let inner_req = inner.request_id.clone();
            broker.remote_approvals.lock().unwrap().insert(
                outer_req.clone(),
                RemotePendingApproval {
                    session: session.clone(),
                    sandbox_id: ev.sandbox_id.clone(),
                    inner_request_id: inner_req,
                    event: ev.clone(),
                    notified_clients: Vec::new(),
                    responding_by: None,
                },
            );
            let owner = broker
                .sandboxes
                .lock()
                .unwrap()
                .get(&ev.sandbox_id)
                .map(|s| s.owner);
            let clients: Vec<ClientInfo> = broker.clients.lock().unwrap().values().cloned().collect();
            let line = serde_json::to_string(&Notification::new(N_APPROVAL_REQUEST, &ev))
                .unwrap_or_default();
            let Some(owner) = owner else { return };
            for c in clients {
                if !c.wants_approve || (c.id != owner && !c.wants_observe) {
                    continue;
                }
                let claimed = {
                    let mut map = broker.remote_approvals.lock().unwrap();
                    match map.get_mut(&outer_req) {
                        Some(p) if !p.notified_clients.contains(&c.id) => {
                            p.notified_clients.push(c.id);
                            true
                        }
                        _ => false,
                    }
                };
                if claimed && c.tx.send(line.clone()).is_err() {
                    if let Some(p) = broker.remote_approvals.lock().unwrap().get_mut(&outer_req) {
                        p.notified_clients.retain(|id| *id != c.id);
                    }
                }
            }
        }
        N_APPROVAL_RESOLVED => {
            let Ok(inner) = serde_json::from_value::<ApprovalResolvedEvent>(n.params.clone()) else {
                return;
            };
            let outer_req = session.outer_id(&inner.request_id);
            let removed = broker.remote_approvals.lock().unwrap().remove(&outer_req);
            let Some(pending) = removed else { return };
            let resolved = ApprovalResolvedEvent {
                request_id: outer_req,
                decision: inner.decision.clone(),
                by: pending.responding_by.clone().unwrap_or(inner.by),
            };
            let line = serde_json::to_string(&Notification::new(N_APPROVAL_RESOLVED, &resolved))
                .unwrap_or_default();
            for cid in &pending.notified_clients {
                broker.send_to_client(*cid, line.clone());
            }
            if inner.decision == "allow_always" {
                let s = session.clone();
                tokio::spawn(async move {
                    if let Err(e) = sync_always_grants(&s).await {
                        tracing::warn!(sandbox = %s.outer_sandbox_id, error = %e, "failed to mirror always grants");
                    }
                });
            }
        }
        N_EXEC_OUTPUT => {
            let Ok(mut ev) = serde_json::from_value::<ExecOutputEvent>(n.params.clone()) else {
                return;
            };
            ev.exec_id = session.outer_id(&ev.exec_id);
            broker.emit(N_EXEC_OUTPUT, ev);
        }
        N_EXEC_EXIT => {
            let Ok(mut ev) = serde_json::from_value::<ExecExitEvent>(n.params.clone()) else {
                return;
            };
            ev.exec_id = session.outer_id(&ev.exec_id);
            let known = {
                let map = broker.remote_execs.lock().unwrap();
                if let Some(r) = map.get(&ev.exec_id) {
                    r.exited.store(true, Ordering::SeqCst);
                    true
                } else {
                    false
                }
            };
            if !known {
                broker
                    .remote_exits_seen
                    .lock()
                    .unwrap()
                    .insert(ev.exec_id.clone());
            }
            broker.emit(N_EXEC_EXIT, ev);
        }
        N_ACCESS_DENIED => {
            let Ok(mut ev) = serde_json::from_value::<AccessDeniedEvent>(n.params.clone()) else {
                return;
            };
            ev.request_id = session.outer_id(&ev.request_id);
            ev.sandbox_id = session.outer_sandbox_id.clone();
            if let Some(eid) = &ev.exec_id {
                ev.exec_id = Some(session.outer_id(eid));
            }
            if ev.kind == "file" {
                ev.target = session.to_outer_path(&ev.target);
            }
            broker.emit(N_ACCESS_DENIED, ev);
        }
        N_SANDBOX_EVENT => {
            let Ok(mut ev) = serde_json::from_value::<SandboxEvent>(n.params.clone()) else {
                return;
            };
            ev.sandbox_id = session.outer_sandbox_id.clone();
            broker.emit(N_SANDBOX_EVENT, ev);
        }
        _ => {}
    }
}

pub async fn sync_always_grants(session: &Arc<RemoteSession>) -> Result<(), String> {
    let list: GrantListResult = session
        .request(
            M_GRANT_LIST,
            GrantListParams {
                sandbox_id: session.inner_sandbox_id.clone(),
            },
        )
        .await
        .map_err(|(code, msg)| format!("inner grant.list {code}: {msg}"))?;
    let entries: Vec<StoredGrant> = list
        .always
        .into_iter()
        .map(|g| StoredGrant {
            grant_id: g.grant_id,
            kind: g.kind,
            target: session.to_outer_path(&g.target),
            access: g.access,
            created_at: g.created_at,
            created_by: g.created_by,
            scope: "always".into(),
            journal_ids: Vec::new(),
        })
        .collect();
    session
        .grants
        .replace_always(entries)
        .map_err(|e| format!("persist always grants: {e}"))
}
