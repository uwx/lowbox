//! Approval flow: coalescing, negative cache, rate-cap summaries, RPC
//! notification, decision persistence, and ACL/always/session grant application.

use lowbox_proto::rpc::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::broker::{apply_file_grant_acl, Broker};
use crate::grants::grant_target_matches;
use crate::paths;
use crate::profile;
use crate::sandbox::Sandbox;
use crate::util;

#[derive(Debug, Clone)]
pub struct ApprovalSpec {
    pub sandbox_id: String,
    pub exec_id: Option<String>,
    pub pid: u32,
    pub image: String,
    /// file | network
    pub kind: String,
    /// Display target (normalized DOS path or host:port).
    pub target: String,
    /// Matching key: match_key(path) for files, lowercase host:port for network.
    pub target_key: String,
    pub access: String,
    pub need_write: bool,
}

#[derive(Debug, Clone)]
pub struct ApprovalOutcome {
    pub decision: Decision,
    pub widen_to: Option<String>,
    pub by: String,
    pub acl_applied: bool,
    pub reason: String,
    pub granted_target: Option<String>,
}

impl ApprovalOutcome {
    pub fn denied(reason: &str) -> Self {
        Self {
            decision: Decision::Deny,
            widen_to: None,
            by: String::new(),
            acl_applied: false,
            reason: reason.into(),
            granted_target: None,
        }
    }
}

pub struct PendingApproval {
    pub spec: ApprovalSpec,
    pub held_specs: Vec<ApprovalSpec>,
    pub deadline: String,
    pub deadline_instant: tokio::time::Instant,
    pub waiters: Vec<tokio::sync::oneshot::Sender<ApprovalOutcome>>,
    pub notified_clients: Vec<u64>,
    pub summary: bool,
    pub count: Option<u32>,
    pub coalesce_key: Option<String>,
    pub summary_sandbox: Option<String>,
}

#[derive(Default)]
pub struct ApprovalState {
    pub pending: HashMap<String, PendingApproval>,
    pub coalesce: HashMap<String, String>,
    pub summary: HashMap<String, String>,
}

const RATE_CAP: usize = 20;

/// Build the RPC notification payload for a pending request.
pub fn request_event(request_id: &str, pending: &PendingApproval) -> ApprovalRequestEvent {
    ApprovalRequestEvent {
        request_id: request_id.to_string(),
        sandbox_id: pending.spec.sandbox_id.clone(),
        exec_id: pending.spec.exec_id.clone(),
        pid: pending.spec.pid,
        image: pending.spec.image.clone(),
        kind: pending.spec.kind.clone(),
        target: pending.spec.target.clone(),
        access: pending.spec.access.clone(),
        deadline: pending.deadline.clone(),
        summary: pending.summary,
        count: pending.count,
    }
}

/// Ask for approval through connected JSON-RPC approvers. Resolves when an
/// approver calls `approval.respond`, or denies on timeout. Returns the
/// outcome to the waiting hook/network task.
pub async fn request_approval(
    broker: &Arc<Broker>,
    sandbox: &Arc<Sandbox>,
    spec: ApprovalSpec,
) -> ApprovalOutcome {
    if sandbox.grants.is_negative(&spec.kind, &spec.target_key) {
        return ApprovalOutcome::denied("declined");
    }
    let key = format!(
        "{}|{}|{}|{}",
        spec.sandbox_id, spec.kind, spec.target_key, spec.access
    );
    let timeout_ms = sandbox.policy.approval_timeout_ms();

    enum Action {
        Wait(tokio::sync::oneshot::Receiver<ApprovalOutcome>),
        WaitUpdated(tokio::sync::oneshot::Receiver<ApprovalOutcome>, String, Vec<u64>),
        New {
            rid: String,
            disp_spec: ApprovalSpec,
            deadline: String,
            deadline_instant: tokio::time::Instant,
            summary: bool,
            count: Option<u32>,
            rx: tokio::sync::oneshot::Receiver<ApprovalOutcome>,
        },
    }

    let action = {
        let mut st = broker.approvals.lock().unwrap();
        let coalesce_hit = st
            .coalesce
            .get(&key)
            .cloned()
            .filter(|rid| st.pending.contains_key(rid));
        if let Some(rid) = coalesce_hit {
            let p = st.pending.get_mut(&rid).unwrap();
            let (tx, rx) = tokio::sync::oneshot::channel();
            p.waiters.push(tx);
            p.held_specs.push(spec.clone());
            Action::Wait(rx)
        } else {
            let open_for_sandbox = st
                .pending
                .values()
                .filter(|p| p.spec.sandbox_id == sandbox.id && !p.summary)
                .count();
            if open_for_sandbox >= RATE_CAP {
                let summary_hit = st
                    .summary
                    .get(&sandbox.id)
                    .cloned()
                    .filter(|rid| st.pending.contains_key(rid));
                if let Some(sum_rid) = summary_hit {
                    let p = st.pending.get_mut(&sum_rid).unwrap();
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    p.waiters.push(tx);
                    p.held_specs.push(spec.clone());
                    let n = p.held_specs.len() as u32;
                    p.count = Some(n);
                    let notified = p.notified_clients.clone();
                    let display = summary_display_target(&p.held_specs);
                    let ev = ApprovalRequestEvent {
                        request_id: sum_rid.clone(),
                        sandbox_id: p.spec.sandbox_id.clone(),
                        exec_id: p.spec.exec_id.clone(),
                        pid: p.spec.pid,
                        image: p.spec.image.clone(),
                        kind: p.spec.kind.clone(),
                        target: display,
                        access: p.spec.access.clone(),
                        deadline: p.deadline.clone(),
                        summary: true,
                        count: Some(n),
                    };
                    let line = serde_json::to_string(&Notification::new(N_APPROVAL_REQUEST, &ev))
                        .unwrap_or_default();
                    Action::WaitUpdated(rx, line, notified)
                } else {
                    let rid = util::random_id("ap");
                    let deadline_instant =
                        tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
                    let deadline =
                        util::rfc3339(SystemTime::now() + Duration::from_millis(timeout_ms));
                    let mut display_spec = spec.clone();
                    display_spec.target = summary_display_target(std::slice::from_ref(&spec));
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    st.pending.insert(
                        rid.clone(),
                        PendingApproval {
                            spec: display_spec.clone(),
                            held_specs: vec![spec.clone()],
                            deadline: deadline.clone(),
                            deadline_instant,
                            waiters: vec![tx],
                            notified_clients: Vec::new(),
                            summary: true,
                            count: Some(1),
                            coalesce_key: None,
                            summary_sandbox: Some(sandbox.id.clone()),
                        },
                    );
                    st.summary.insert(sandbox.id.clone(), rid.clone());
                    Action::New {
                        rid,
                        disp_spec: display_spec,
                        deadline,
                        deadline_instant,
                        summary: true,
                        count: Some(1),
                        rx,
                    }
                }
            } else {
                let rid = util::random_id("ap");
                let deadline_instant =
                    tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
                let deadline = util::rfc3339(SystemTime::now() + Duration::from_millis(timeout_ms));
                let (tx, rx) = tokio::sync::oneshot::channel();
                st.pending.insert(
                    rid.clone(),
                    PendingApproval {
                        spec: spec.clone(),
                        held_specs: vec![spec.clone()],
                        deadline: deadline.clone(),
                        deadline_instant,
                        waiters: vec![tx],
                        notified_clients: Vec::new(),
                        summary: false,
                        count: None,
                        coalesce_key: Some(key.clone()),
                        summary_sandbox: None,
                    },
                );
                st.coalesce.insert(key.clone(), rid.clone());
                Action::New {
                    rid,
                    disp_spec: spec.clone(),
                    deadline,
                    deadline_instant,
                    summary: false,
                    count: None,
                    rx,
                }
            }
        }
    };

    match action {
        Action::Wait(rx) => rx.await.unwrap_or_else(|_| ApprovalOutcome::denied("declined")),
        Action::WaitUpdated(rx, line, notified) => {
            for cid in notified {
                broker.send_to_client(cid, line.clone());
            }
            rx.await.unwrap_or_else(|_| ApprovalOutcome::denied("declined"))
        }
        Action::New {
            rid,
            disp_spec,
            deadline,
            deadline_instant,
            summary,
            count,
            rx,
        } => {
            let clients: Vec<crate::broker::ClientInfo> =
                broker.clients.lock().unwrap().values().cloned().collect();
            let ev = ApprovalRequestEvent {
                request_id: rid.clone(),
                sandbox_id: sandbox.id.clone(),
                exec_id: disp_spec.exec_id.clone(),
                pid: disp_spec.pid,
                image: disp_spec.image.clone(),
                kind: disp_spec.kind.clone(),
                target: disp_spec.target.clone(),
                access: disp_spec.access.clone(),
                deadline: deadline.clone(),
                summary,
                count,
            };
            let line = serde_json::to_string(&Notification::new(N_APPROVAL_REQUEST, &ev))
                .unwrap_or_default();
            for c in clients {
                if c.wants_approve && (c.id == sandbox.owner || c.wants_observe) {
                    // Claim the notification under the approvals lock so a
                    // concurrent hello replay cannot deliver it twice.
                    let claimed = {
                        let mut st = broker.approvals.lock().unwrap();
                        match st.pending.get_mut(&rid) {
                            Some(p) if !p.notified_clients.contains(&c.id) => {
                                p.notified_clients.push(c.id);
                                true
                            }
                            _ => false,
                        }
                    };
                    if claimed && c.tx.send(line.clone()).is_err() {
                        if let Some(p) = broker.approvals.lock().unwrap().pending.get_mut(&rid) {
                            p.notified_clients.retain(|id| *id != c.id);
                        }
                    }
                }
            }
            {
                let b = broker.clone();
                let rid2 = rid.clone();
                tokio::spawn(async move {
                    tokio::time::sleep_until(deadline_instant).await;
                    let _ = resolve_approval(&b, &rid2, Decision::Deny, None, "timeout", Some("timeout"));
                });
            }
            rx.await.unwrap_or_else(|_| ApprovalOutcome::denied("declined"))
        }
    }
}

/// First valid answer wins. Applies ACLs/grants before waking waiters.
pub fn resolve_approval(
    broker: &Arc<Broker>,
    request_id: &str,
    decision: Decision,
    widen_to: Option<&str>,
    by: &str,
    forced_reason: Option<&str>,
) -> Result<(), String> {
    let pending = {
        let mut st = broker.approvals.lock().unwrap();
        let p = st
            .pending
            .remove(request_id)
            .ok_or_else(|| format!("unknown or already resolved request {request_id}"))?;
        if let Some(k) = &p.coalesce_key {
            st.coalesce.remove(k);
        }
        if let Some(sb) = &p.summary_sandbox {
            if st.summary.get(sb).map(|s| s.as_str()) == Some(request_id) {
                st.summary.remove(sb);
            }
        }
        p
    };

    if pending.summary && decision == Decision::AllowOnce {
        // Summary approval covers the prefix; treat allow_once like a session grant.
    }

    let sandbox = broker.sandbox(&pending.spec.sandbox_id).ok();
    let mut acl_journal_ids: Vec<i64> = Vec::new();
    let mut effective_target: Option<String> = None;
    let mut outcome_error: Option<String> = None;

    // Tools list the folders above their project over and over to look up their
    // own path. An answer covers that listing only, never the folder's contents,
    // and holds for the session: a build would otherwise stall on every lookup.
    let listing_above = pending.spec.kind == "file"
        && !pending.spec.need_write
        && !pending.summary
        && widen_to.is_none()
        && sandbox.as_ref().is_some_and(|sb| sb.policy.is_above_granted(&pending.spec.target));

    if listing_above {
        if let Some(sb) = &sandbox {
            match decision {
                Decision::AllowSession | Decision::AllowAlways => sb.grants.add_listing(&pending.spec.target_key),
                Decision::Deny | Decision::DenySession => sb.grants.add_negative("file", &pending.spec.target_key),
                Decision::AllowOnce => {}
            }
        }
    } else if matches!(decision, Decision::AllowSession | Decision::AllowAlways) {
        if let Some(sb) = &sandbox {
            let spec = &pending.spec;
            let target_pattern: Result<String, String> = if spec.kind == "file" {
                if pending.summary {
                    Ok(summary_widen_pattern(&pending.held_specs))
                } else if let Some(w) = widen_to {
                    validate_widen(w, sb).and_then(|pat| {
                        verify_widen_covers(&pat, &spec.target)?;
                        Ok(pat)
                    })
                } else {
                    Ok(spec.target.replace('\\', "/"))
                }
            } else if spec.kind == "registry" {
                if pending.summary {
                    Ok(summary_widen_pattern(&pending.held_specs))
                } else if let Some(w) = widen_to {
                    validate_widen_registry(w).and_then(|pat| {
                        verify_widen_covers_registry(&pat, &spec.target)?;
                        Ok(pat)
                    })
                } else {
                    Ok(spec.target.clone())
                }
            } else {
                Ok(spec.target.to_ascii_lowercase())
            };
            match target_pattern {
                Ok(target) => {
                    let protected_grant = (spec.kind == "file"
                        && paths::is_protected_grant_target(&target))
                        || (spec.kind == "registry"
                            && paths::registry_grant_is_protected(&target));
                    if protected_grant {
                        // Never persist a grant on a drive root, SystemRoot,
                        // Program Files or the user's profile root; deliver this
                        // open only via the duplicated handle.
                        tracing::warn!(target = %target, "refusing persistent grant on protected root");
                        broker.audit(
                            Some(&sb.id),
                            Some(by),
                            "grant_refused",
                            Some(&target),
                            Some(&spec.access),
                            Some("deny"),
                            Some("protected_root"),
                            None,
                        );
                    } else {
                        effective_target = Some(target.clone());
                        if decision == Decision::AllowAlways && spec.kind == "file" {
                            match apply_file_grant_acl(broker, sb, &target, &spec.access, None) {
                                Ok(ids) => acl_journal_ids = ids,
                                Err(e) => {
                                    tracing::warn!(target = %target, error = %e, "allow_always ACL apply failed; grant still recorded");
                                }
                            }
                        }
                        // Persist/session grant.
                        let grant_res = if decision == Decision::AllowAlways {
                            sb.grants
                                .add_always(&spec.kind, &target, &spec.access, by, acl_journal_ids.clone())
                                .map(|_| ())
                        } else {
                            sb.grants.add_session(&spec.kind, &target, &spec.access, by);
                            Ok(())
                        };
                        if let Err(e) = grant_res {
                            tracing::warn!(error = %e, "failed to record grant");
                        }
                        if decision == Decision::AllowAlways && !acl_journal_ids.is_empty() {
                            // Stamp journal rows with the grant id we just created.
                            let grants = sb.grants.always_grants();
                            if let Some(g) = grants.last() {
                                for id in &acl_journal_ids {
                                    let _ = broker.acl.journal.set_grant_id(*id, &g.grant_id);
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    // Widen validation failure: deny rather than silently weaken.
                    outcome_error = Some(e);
                }
            }
        } else {
            outcome_error = Some("sandbox no longer exists".into());
        }
    }

    let final_decision = if outcome_error.is_some() {
        Decision::Deny
    } else {
        decision
    };
    let acl_applied = matches!(final_decision, Decision::AllowAlways) && !acl_journal_ids.is_empty();
    let reason = forced_reason
        .map(|s| s.to_string())
        .unwrap_or_else(|| match final_decision {
            Decision::Deny | Decision::DenySession => "declined".into(),
            _ => String::new(),
        });

    // Negative cache for deny_session.
    if final_decision == Decision::DenySession {
        if let Some(sb) = &sandbox {
            for hs in &pending.held_specs {
                sb.grants.add_negative(&hs.kind, &hs.target_key);
            }
        }
    }

    let outcome = ApprovalOutcome {
        decision: final_decision,
        widen_to: widen_to.map(|s| s.to_string()),
        by: if by.is_empty() { "unknown".into() } else { by.to_string() },
        acl_applied,
        reason: reason.clone(),
        granted_target: effective_target,
    };
    for tx in pending.waiters {
        let _ = tx.send(outcome.clone());
    }

    // Notify other approvers.
    let resolved = Notification::new(
        N_APPROVAL_RESOLVED,
        ApprovalResolvedEvent {
            request_id: request_id.to_string(),
            decision: final_decision.as_str().into(),
            by: outcome.by.clone(),
        },
    );
    let line = serde_json::to_string(&resolved).unwrap_or_default();
    for cid in &pending.notified_clients {
        broker.send_to_client(*cid, line.clone());
    }

    // access.denied events for declined/timeout/deny-rule-free denials.
    if matches!(final_decision, Decision::Deny | Decision::DenySession) {
        for hs in &pending.held_specs {
            broker.emit(
                N_ACCESS_DENIED,
                AccessDeniedEvent {
                    request_id: request_id.to_string(),
                    sandbox_id: hs.sandbox_id.clone(),
                    exec_id: hs.exec_id.clone(),
                    pid: hs.pid,
                    image: hs.image.clone(),
                    kind: hs.kind.clone(),
                    target: hs.target.clone(),
                    access: hs.access.clone(),
                    reason: reason.clone(),
                    rule: outcome_error.clone(),
                },
            );
        }
    }

    broker.audit(
        Some(&pending.spec.sandbox_id),
        Some(&outcome.by),
        "approval_decision",
        Some(&pending.spec.target),
        Some(&pending.spec.access),
        Some(final_decision.as_str()),
        Some(&reason),
        outcome_error.as_deref(),
    );

    Ok(())
}

fn summary_display_target(specs: &[ApprovalSpec]) -> String {
    let targets: Vec<String> = specs.iter().map(|s| s.target.clone()).collect();
    match common_prefix_dir(&targets) {
        Some(p) => p,
        None => specs
            .first()
            .map(|s| s.target.clone())
            .unwrap_or_default(),
    }
}

fn summary_widen_pattern(specs: &[ApprovalSpec]) -> String {
    let targets: Vec<String> = specs.iter().map(|s| s.target.clone()).collect();
    let prefix = common_prefix_dir(&targets)
        .or_else(|| targets.first().cloned())
        .unwrap_or_default();
    format!("{}/**", prefix.trim_end_matches(['\\', '/']).replace('\\', "/"))
}

/// Longest common directory prefix (case-insensitive); for one path returns
/// its parent directory.
pub fn common_prefix_dir(paths_in: &[String]) -> Option<String> {
    if paths_in.is_empty() {
        return None;
    }
    let split = |p: &str| -> Vec<String> {
        p.replace('/', "\\")
            .split('\\')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect()
    };
    let first = split(&paths_in[0]);
    let first_has_drive = paths_in[0].len() >= 2 && paths_in[0].as_bytes()[1] == b':';
    let mut common_len = first.len();
    for p in &paths_in[1..] {
        let parts = split(p);
        let mut i = 0;
        while i < common_len && i < parts.len() && first[i].eq_ignore_ascii_case(&parts[i]) {
            i += 1;
        }
        common_len = i;
        if common_len == 0 {
            break;
        }
    }
    if paths_in.len() == 1 {
        // Parent directory of the single path.
        if common_len > 1 || (common_len == 1 && first.len() > 1) {
            common_len -= 1;
        } else if first_has_drive {
            // C:\file -> keep drive root
        }
    }
    if common_len == 0 {
        return None;
    }
    let mut out = String::new();
    for (i, part) in first[..common_len].iter().enumerate() {
        if i == 0 {
            out.push_str(part);
            if first_has_drive &&
                (common_len > 1 || paths_in.len() == 1)
            {
                out.push('\\');
            }
        } else {
            if !out.ends_with('\\') {
                out.push('\\');
            }
            out.push_str(part);
        }
    }
    // For a multi-path prefix that is itself a full path of one entry, it's a dir.
    if out.len() == 2 && out.ends_with(':') {
        out.push('\\');
    }
    Some(out)
}

fn validate_widen(widen: &str, sandbox: &Arc<Sandbox>) -> Result<String, String> {
    let raw = widen.trim();
    if raw.is_empty() {
        return Err("empty widen_to".into());
    }
    let mut vars = BTreeMap::new();
    vars.insert("WORKSPACE".to_string(), sandbox.workspace.clone());
    vars.insert("SANDBOX_HOME".to_string(), sandbox.home.clone());
    let mut expanded = profile::expand_pattern(raw, &sandbox.workspace, &vars)?;
    if !expanded.contains(['*', '?', '[', '{']) {
        expanded = format!("{}/**", expanded.trim_end_matches('/'));
    }
    let root = paths::static_root(&expanded)
        .ok_or_else(|| format!("widen_to pattern {widen:?} has no directory root"))?;
    if let Some(name) = paths::protected_root_name(&root) {
        return Err(format!(
            "widening refused past {} ({}) from {widen:?}",
            name, root
        ));
    }
    Ok(expanded)
}

fn verify_widen_covers(pattern: &str, original: &str) -> Result<(), String> {
    let key = paths::match_key(original);
    let gp = paths::glob_path(original);
    if grant_target_matches(pattern, &key, &gp) {
        Ok(())
    } else {
        Err(format!(
            "widen_to pattern {pattern:?} does not cover requested target {original:?}"
        ))
    }
}

fn validate_widen_registry(widen: &str) -> Result<String, String> {
    let raw = widen.trim();
    if raw.is_empty() {
        return Err("empty widen_to".into());
    }
    let norm = raw.replace('/', "\\");
    profile::validate_registry_pattern(&norm)?;
    let mut pat = norm.trim_end_matches('\\').to_string();
    if !pat.contains(['*', '?', '[', '{']) {
        pat.push_str("\\**");
    }
    if paths::registry_grant_is_protected(&pat) {
        return Err(format!(
            "registry widen_to pattern {pat:?} targets a protected hive root"
        ));
    }
    Ok(pat)
}

fn verify_widen_covers_registry(pattern: &str, original: &str) -> Result<(), String> {
    let key = paths::match_key(original);
    let gp = original.replace('\\', "/");
    if grant_target_matches(pattern, &key, &gp) {
        Ok(())
    } else {
        Err(format!(
            "widen_to pattern {pattern:?} does not cover requested target {original:?}"
        ))
    }
}

/// Convenience used by the network proxy.
pub async fn request_network_approval(
    broker: &Arc<Broker>,
    sandbox: &Arc<Sandbox>,
    host: &str,
    port: u16,
    pid: u32,
    image: &str,
) -> ApprovalOutcome {
    let target = format!("{}:{}", host.to_ascii_lowercase(), port);
    request_approval(
        broker,
        sandbox,
        ApprovalSpec {
            sandbox_id: sandbox.id.clone(),
            exec_id: None,
            pid,
            image: image.to_string(),
            kind: "network".into(),
            target: target.clone(),
            target_key: target,
            access: "connect".into(),
            need_write: false,
        },
    )
    .await
}

#[allow(dead_code)]
fn _unused(_: HashSet<String>) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_for_single_and_multiple_paths() {
        let one = vec![r"C:\Users\maxine\.rustup\toolchains\stable\file".to_string()];
        assert_eq!(
            common_prefix_dir(&one).unwrap().to_ascii_lowercase(),
            r"c:\users\maxine\.rustup\toolchains\stable"
        );
        let many = vec![
            r"C:\Users\maxine\.rustup\a\1.txt".to_string(),
            r"C:\Users\maxine\.rustup\b\2.txt".to_string(),
            r"C:\Users\maxine\.rustup\c\3.txt".to_string(),
        ];
        assert_eq!(
            common_prefix_dir(&many).unwrap().to_ascii_lowercase(),
            r"c:\users\maxine\.rustup"
        );
        let diff = vec![r"C:\a\x.txt".to_string(), r"D:\b\y.txt".to_string()];
        assert!(common_prefix_dir(&diff).is_none());
    }

    #[test]
    fn summary_target_lowercase_key() {
        let specs = vec![ApprovalSpec {
            sandbox_id: "sb".into(),
            exec_id: None,
            pid: 1,
            image: "cargo.exe".into(),
            kind: "file".into(),
            target: r"C:\Users\x\.cargo\config.toml".into(),
            target_key: r"c:\users\x\.cargo\config.toml".into(),
            access: "read".into(),
            need_write: false,
        }];
        assert_eq!(summary_display_target(&specs), r"C:\Users\x\.cargo");
        assert_eq!(summary_widen_pattern(&specs), "C:/Users/x/.cargo/**");
    }
}
