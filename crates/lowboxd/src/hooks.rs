//! Per-sandbox hook pipe server and the broker-side decision / open / duplicate
//! path for file access requests from the injected hook DLL.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use lowbox_proto::hook::{self, Header, Reply, RequestMeta, FLAG_LOOKUP};
use lowbox_proto::rpc::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::NamedPipeServer;
use windows_sys::Win32::Foundation::{CloseHandle, DuplicateHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandleEx, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_NO_BUFFERING,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_RANDOM_ACCESS, FILE_FLAG_SEQUENTIAL_SCAN,
    FILE_FLAG_WRITE_THROUGH, OPEN_EXISTING,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
    HKEY_USERS,
};

use crate::approvals::{self, ApprovalSpec};
use crate::broker::Broker;
use crate::paths::{self, OwnedHandle};
use crate::profile::{FileRule, InjectMode, ProbePolicy, UncPolicy};
use crate::sandbox::{process_image, Sandbox};
use crate::util;

/// NtCreateFile disposition: fail unless the file exists.
const FILE_OPEN: u32 = 1;
/// NtCreateFile disposition: fail if the file exists.
const FILE_CREATE: u32 = 2;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: i32 = 0xC000_003Au32 as i32;
const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035u32 as i32;
const STATUS_SHARING_VIOLATION: i32 = 0xC000_0043u32 as i32;
const STATUS_OBJECT_NAME_INVALID: i32 = 0xC000_0033u32 as i32;

const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
const FILE_READ_DATA: u32 = 0x1;
const FILE_WRITE_DATA: u32 = 0x2;
const FILE_APPEND_DATA: u32 = 0x4;
const FILE_READ_EA: u32 = 0x8;
const FILE_WRITE_EA: u32 = 0x10;
const FILE_EXECUTE: u32 = 0x20;
const FILE_DELETE_CHILD: u32 = 0x40;
const DELETE: u32 = 0x0001_0000;
const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_READ: u32 = 0x8000_0000;

const WRITE_BITS: u32 = GENERIC_WRITE
    | GENERIC_ALL
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | FILE_DELETE_CHILD
    | WRITE_DAC
    | WRITE_OWNER;

const STRIP_ALWAYS: u32 = WRITE_DAC | WRITE_OWNER | ACCESS_SYSTEM_SECURITY;

// Registry access masks.
const KEY_SET_VALUE: u32 = 0x0002;
const KEY_CREATE_SUB_KEY: u32 = 0x0004;
const KEY_CREATE_LINK: u32 = 0x0020;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const KEY_READ: u32 = 0x0002_0019;
const KEY_WRITE: u32 = 0x0002_0006;
const KEY_ALL_ACCESS: u32 = 0x000F_003F;
const REG_WRITE_BITS: u32 = KEY_SET_VALUE
    | KEY_CREATE_SUB_KEY
    | KEY_CREATE_LINK
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

pub fn spawn_hook_server(
    broker: Arc<Broker>,
    sandbox: Arc<Sandbox>,
) -> tokio::task::AbortHandle {
    let user_sid = broker.user_sid.clone();
    tokio::spawn(async move {
        let sddl = format!(
            "D:P(A;;GA;;;{user_sid})(A;;GA;;;{})",
            sandbox.container_sid
        );
        loop {
            let handle = match crate::server::create_pipe_instance(&sandbox.hook_pipe, &sddl, false) {
                Ok(h) => h,
                Err(e) => {
                    tracing::warn!(pipe = %sandbox.hook_pipe, error = %e, "hook pipe create failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let server = match unsafe {
                NamedPipeServer::from_raw_handle(handle.into_raw() as _)
            } {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!("hook pipe wrap failed: {e}");
                    continue;
                }
            };
            if let Err(e) = server.connect().await {
                tracing::debug!("hook pipe connect ended: {e}");
                continue;
            }
            let mut pid = 0u32;
            let ok = unsafe { GetNamedPipeClientProcessId(server.as_raw_handle() as HANDLE, &mut pid) };
            if ok == 0 || !pid_in_sandbox_job(&sandbox, pid) {
                tracing::warn!(pid, "hook pipe connection not in sandbox job; closing");
                continue;
            }
            let b = broker.clone();
            let sb = sandbox.clone();
            tokio::spawn(async move {
                handle_hook_connection(server, pid, b, sb).await;
            });
        }
    })
    .abort_handle()
}

use std::os::windows::io::AsRawHandle;

/// The folder of each process's last quietly refused probe. When a file's
/// attributes are refused, programs look the name up by listing its folder
/// (`stat` in the C runtime and Python, `GetFileAttributes` callers). That is
/// the same question, so it gets the same answer, once.
#[derive(Default)]
pub struct RefusedProbes(std::sync::Mutex<std::collections::HashMap<u32, String>>);

impl RefusedProbes {
    const MAX_PROCESSES: usize = 256;

    fn refused(&self, pid: u32, target_key: &str) {
        let Some((folder, name)) = target_key.rsplit_once('\\') else { return };
        if name.is_empty() {
            return;
        }
        let mut last = self.0.lock().unwrap();
        if last.len() >= Self::MAX_PROCESSES {
            last.clear();
        }
        last.insert(pid, folder.to_string());
    }

    /// Whether listing `target_key` only repeats the last probe of `pid`.
    fn repeats(&self, pid: u32, target_key: &str) -> bool {
        self.0.lock().unwrap().remove(&pid).is_some_and(|folder| folder == target_key.trim_end_matches('\\'))
    }
}

fn pid_in_sandbox_job(sandbox: &Sandbox, pid: u32) -> bool {
    use windows_sys::Win32::System::JobObjects::IsProcessInJob;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return false;
        }
        let job = sandbox.job.lock().unwrap();
        let Some(job) = job.as_ref() else {
            CloseHandle(h);
            return false;
        };
        let mut in_job = 0;
        let ok = IsProcessInJob(h, job.0, &mut in_job);
        CloseHandle(h);
        ok != 0 && in_job != 0
    }
}

async fn handle_hook_connection(
    mut pipe: NamedPipeServer,
    pid: u32,
    broker: Arc<Broker>,
    sandbox: Arc<Sandbox>,
) {
    let client_proc = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
    let client_proc = if client_proc.is_null() {
        tracing::warn!(pid, "OpenProcess(PROCESS_DUP_HANDLE) failed for hook client");
        return;
    } else {
        OwnedHandle(client_proc)
    };
    let client_proc_raw = client_proc.0 as usize;
    loop {
        let mut hbuf = [0u8; hook::HEADER_LEN];
        if pipe.read_exact(&mut hbuf).await.is_err() {
            break;
        }
        let Some(header) = Header::from_bytes(&hbuf) else {
            break;
        };
        if header.len as usize > hook::MAX_PAYLOAD {
            break;
        }
        let mut payload = vec![0u8; header.len as usize];
        if !payload.is_empty() && pipe.read_exact(&mut payload).await.is_err() {
            break;
        }
        let reply: Option<Reply> = match header.kind {
            hook::KIND_PING => Some(Reply::Pong),
            hook::KIND_REQUEST => {
                let mut units = vec![0u16; hook::MAX_PATH_UNITS];
                let r = match hook::decode_request_payload_units(&payload, &mut units) {
                    Some((meta, n)) => {
                        let path = String::from_utf16_lossy(&units[..n]);
                        if meta.flags & hook::FLAG_REGISTRY != 0 {
                            handle_registry_access_request(
                                &broker,
                                &sandbox,
                                pid,
                                client_proc_raw,
                                header.request_id,
                                meta,
                                &path,
                            )
                            .await
                        } else {
                            handle_access_request(
                                &broker,
                                &sandbox,
                                pid,
                                client_proc_raw,
                                header.request_id,
                                meta,
                                &path,
                            )
                            .await
                        }
                    }
                    None => Reply::Deny(STATUS_ACCESS_DENIED),
                };
                Some(r)
            }
            hook::KIND_CHILD_QUERY => {
                let r = handle_child_query(&broker, &sandbox, pid, &payload);
                Some(r)
            }
            hook::KIND_FRAME_BUFFER => {
                if let Some((window, section)) = hook::decode_frame_buffer(&payload) {
                    sandbox.frames.add(client_proc.0, pid, window, section);
                }
                None
            }
            hook::KIND_EVENT => {
                if let Some(msg) = hook::decode_event(&payload) {
                    handle_hook_event(&broker, &sandbox, &msg);
                }
                None
            }
            _ => None,
        };
        let Some(reply) = reply else {
            continue;
        };
        let mut out = [0u8; 64];
        let Some(n) = hook::encode_reply(header.request_id, reply, &mut out) else {
            break;
        };
        if pipe.write_all(&out[..n]).await.is_err() {
            break;
        }
        let _ = pipe.flush().await;
    }
    let _ = client_proc;
}

async fn handle_access_request(
    broker: &Arc<Broker>,
    sandbox: &Arc<Sandbox>,
    pid: u32,
    client_proc_raw: usize,
    request_id: u64,
    meta: RequestMeta,
    raw_path: &str,
) -> Reply {
    // Re-check on every message that the pipe client is in the sandbox job.
    if !pid_in_sandbox_job(sandbox, pid) {
        return Reply::Deny(STATUS_ACCESS_DENIED);
    }
    let exec = find_exec_for_pid(broker, &sandbox.id, pid);
    let exec_id = exec.as_ref().map(|e| e.id.clone());
    let image = exec
        .as_ref()
        .map(|e| e.image.clone())
        .unwrap_or_else(|| process_image(pid));

    let path = match paths::normalize_nt_path(raw_path) {
        Ok(p) => p,
        Err(e) => {
            broker.audit(
                Some(&sandbox.id),
                Some(&image),
                "open",
                Some(raw_path),
                None,
                Some("deny"),
                Some("invalid_path"),
                Some(&e),
            );
            return Reply::Deny(STATUS_ACCESS_DENIED);
        }
    };

    let probe = meta.desired_access & !(FILE_READ_ATTRIBUTES | SYNCHRONIZE | READ_CONTROL) == 0;
    let write_disposition = !matches!(meta.disposition, 1 | 3); // anything but FILE_OPEN / FILE_OPEN_IF
    let need_write = (meta.desired_access & WRITE_BITS) != 0 || write_disposition;
    let access_str = if need_write { "write" } else { "read" };
    let target_key = paths::match_key(&path);
    let policy = &sandbox.policy;

    let deny_event = |reason: &str, rule: Option<&str>| {
        broker.emit(
            N_ACCESS_DENIED,
            AccessDeniedEvent {
                request_id: format!("hk_{request_id:x}"),
                sandbox_id: sandbox.id.clone(),
                exec_id: exec_id.clone(),
                pid,
                image: image.clone(),
                kind: "file".into(),
                target: path.clone(),
                access: access_str.into(),
                reason: reason.into(),
                rule: rule.map(|s| s.to_string()),
            },
        );
        broker.audit(
            Some(&sandbox.id),
            Some(&image),
            "open",
            Some(&path),
            Some(access_str),
            Some("deny"),
            Some(reason),
            rule,
        );
    };

    // Deny rules win over everything, including approvals and grants.
    if let Some(rule) = policy.deny_rule(&path) {
        deny_event("deny_rule", Some(&rule));
        return Reply::Deny(STATUS_ACCESS_DENIED);
    }

    // Standing access and session/always grants.
    let standing = policy.standing(&path, need_write);
    let grant = sandbox.grants.match_file(&path, need_write);
    let may_list = !need_write && sandbox.grants.may_list(&target_key);
    let uncovered = matches!(standing, FileRule::None) && grant.is_none() && !may_list;

    // UNC policy: standing/grants may explicitly cover it; otherwise use unc setting.
    if uncovered && paths::is_unc(&path) {
        if policy.profile.filesystem.unc == UncPolicy::Deny {
            deny_event("deny_rule", Some("unc=deny"));
            return Reply::Deny(STATUS_ACCESS_DENIED);
        }
    }

    // `cmd` reads a volume's name and serial number for `dir`, `del` and programs
    // started by full path, and fails without them. An attribute-only handle to
    // the root gives those, but cannot list the root or open anything below it.
    let volume_query = probe && !need_write && paths::is_drive_root(&path);

    // `ls -l`, `stat` and `cp` open files like this, and as plain readers when
    // it is refused. Asking whether they may write would mislead.
    if uncovered
        && meta.disposition == FILE_OPEN
        && reads_and_keeps_timestamps(meta.desired_access)
        && (!matches!(policy.standing(&path, false), FileRule::None)
            || sandbox.grants.match_file(&path, false).is_some())
    {
        deny_event("read_only", None);
        return Reply::Deny(STATUS_ACCESS_DENIED);
    }

    // `mkdir -p` with a full path creates every folder from the drive down and
    // goes on when one exists. The sandbox knows the folders above its own do,
    // so telling it that, or their attributes, reveals nothing.
    let above_granted = uncovered && policy.is_above_granted(&path);
    if above_granted && meta.disposition == FILE_CREATE && paths::is_directory(&path) {
        return Reply::Deny(STATUS_OBJECT_NAME_COLLISION);
    }

    // Looking up the next folder of a path the sandbox knows is not a listing.
    // The handle reads attributes only; the hook asks again to list with it.
    let (meta, probe) = if above_granted && !need_write && !probe && meta.flags & FLAG_LOOKUP != 0 {
        let desired_access = FILE_READ_ATTRIBUTES | SYNCHRONIZE | meta.desired_access & READ_CONTROL;
        (RequestMeta { desired_access, ..meta }, true)
    } else {
        (meta, probe)
    };

    let allow_write;
    if uncovered && (volume_query || (above_granted && probe && !need_write)) {
        allow_write = false;
    } else if !uncovered {
        allow_write = match &standing {
            FileRule::Allow { write, .. } => *write,
            _ => need_write,
        };
        if !probe {
            broker.audit(
                Some(&sandbox.id),
                Some(&image),
                "open",
                Some(&path),
                Some(access_str),
                Some("allow"),
                Some("standing"),
                None,
            );
        }
    } else {
        // Attribute-only probes: deny quietly by default.
        if probe && policy.profile.filesystem.probe == ProbePolicy::DenyQuietly {
            sandbox.refused_probes.refused(pid, &target_key);
            deny_event("probe", None);
            return Reply::Deny(STATUS_ACCESS_DENIED);
        }
        if sandbox.refused_probes.repeats(pid, &target_key) && !need_write {
            deny_event("probe", None);
            return Reply::Deny(STATUS_ACCESS_DENIED);
        }
        // Learning mode: allow and record for a suggested profile.
        if let Some(e) = &exec {
            if e.learn {
                if let Ok(mut log) = e.learn_log.lock() {
                    log.push(format!("{} = \"{}\"", access_str, path.replace('\\', "/")));
                }
                allow_write = need_write;
                broker.audit(
                    Some(&sandbox.id),
                    Some(&image),
                    "open",
                    Some(&path),
                    Some(access_str),
                    Some("allow"),
                    Some("learn"),
                    None,
                );
                return match open_and_duplicate(
                    broker,
                    sandbox,
                    &meta,
                    &path,
                    allow_write,
                    probe,
                    client_proc_raw,
                    &image,
                    exec_id.as_deref(),
                ) {
                    Ok(h) => Reply::Handle(h),
                    Err(st) => Reply::Deny(st),
                };
            }
        }
        if policy.profile.filesystem.on_denied == crate::profile::OnDenied::Deny {
            deny_event("deny_rule", Some("on_denied=deny"));
            return Reply::Deny(STATUS_ACCESS_DENIED);
        }
        // Ask a human / approving harness.
        let outcome = approvals::request_approval(
            broker,
            sandbox,
            ApprovalSpec {
                sandbox_id: sandbox.id.clone(),
                exec_id: exec_id.clone(),
                pid,
                image: image.clone(),
                kind: "file".into(),
                target: path.clone(),
                target_key: target_key.clone(),
                access: access_str.into(),
                need_write,
            },
        )
        .await;
        match outcome.decision {
            Decision::Deny | Decision::DenySession => {
                if outcome.by.is_empty() {
                    // Negative cache hit: deny silently.
                    deny_event("declined", None);
                }
                return Reply::Deny(STATUS_ACCESS_DENIED);
            }
            Decision::AllowAlways => {
                if outcome.acl_applied && outcome.reason.is_empty() {
                    return Reply::Retry;
                }
                allow_write = need_write;
            }
            Decision::AllowOnce | Decision::AllowSession => {
                allow_write = need_write;
            }
        }
    }

    match open_and_duplicate(
        broker,
        sandbox,
        &meta,
        &path,
        allow_write,
        probe,
        client_proc_raw,
        &image,
        exec_id.as_deref(),
    ) {
        Ok(h) => Reply::Handle(h),
        Err(st) => Reply::Deny(st),
    }
}

/// Broker-side decision and handle-duplication path for registry hooks
/// (`NtCreateKey` / `NtOpenKey` / `NtOpenKeyEx`).
#[allow(clippy::too_many_arguments)]
async fn handle_registry_access_request(
    broker: &Arc<Broker>,
    sandbox: &Arc<Sandbox>,
    pid: u32,
    client_proc_raw: usize,
    request_id: u64,
    meta: RequestMeta,
    raw_path: &str,
) -> Reply {
    if !pid_in_sandbox_job(sandbox, pid) {
        return Reply::Deny(STATUS_ACCESS_DENIED);
    }
    let exec = find_exec_for_pid(broker, &sandbox.id, pid);
    let exec_id = exec.as_ref().map(|e| e.id.clone());
    let image = exec
        .as_ref()
        .map(|e| e.image.clone())
        .unwrap_or_else(|| process_image(pid));

    let canonical = match paths::normalize_registry_path(raw_path, &broker.user_sid) {
        Ok(c) => c,
        Err(e) => {
            broker.emit(
                N_ACCESS_DENIED,
                AccessDeniedEvent {
                    request_id: format!("hk_{request_id:x}"),
                    sandbox_id: sandbox.id.clone(),
                    exec_id: exec_id.clone(),
                    pid,
                    image: image.clone(),
                    kind: "registry".into(),
                    target: raw_path.to_string(),
                    access: "read".into(),
                    reason: "invalid_path".into(),
                    rule: None,
                },
            );
            broker.audit(
                Some(&sandbox.id),
                Some(&image),
                "registry_open",
                Some(raw_path),
                None,
                Some("deny"),
                Some("invalid_path"),
                Some(&e),
            );
            return Reply::Deny(STATUS_ACCESS_DENIED);
        }
    };
    // NtCreateKey is create-or-open: treat it as write so approvals/grants
    // cover key creation even when the caller only asked for read access on
    // the resulting handle.
    let need_write =
        (meta.desired_access & REG_WRITE_BITS) != 0 || meta.disposition == 2;
    let access_str = if need_write { "write" } else { "read" };
    let target_key = paths::match_key(&canonical);
    let policy = &sandbox.policy;

    let deny_event = |reason: &str, rule: Option<&str>| {
        broker.emit(
            N_ACCESS_DENIED,
            AccessDeniedEvent {
                request_id: format!("hk_{request_id:x}"),
                sandbox_id: sandbox.id.clone(),
                exec_id: exec_id.clone(),
                pid,
                image: image.clone(),
                kind: "registry".into(),
                target: canonical.clone(),
                access: access_str.into(),
                reason: reason.into(),
                rule: rule.map(|s| s.to_string()),
            },
        );
        broker.audit(
            Some(&sandbox.id),
            Some(&image),
            "registry_open",
            Some(&canonical),
            Some(access_str),
            Some("deny"),
            Some(reason),
            rule,
        );
    };

    if let Some(rule) = policy.registry_deny_rule(&canonical) {
        deny_event("deny_rule", Some(&rule));
        return Reply::Deny(STATUS_ACCESS_DENIED);
    }

    let standing = policy.check_registry(&canonical, need_write);
    let grant = sandbox.grants.match_registry(&canonical, need_write);
    let uncovered = matches!(standing, FileRule::None) && grant.is_none();
    let allow_write;
    if !uncovered {
        allow_write = match &standing {
            FileRule::Allow { write, .. } => *write,
            _ => need_write,
        };
        broker.audit(
            Some(&sandbox.id),
            Some(&image),
            "registry_open",
            Some(&canonical),
            Some(access_str),
            Some("allow"),
            Some("standing"),
            None,
        );
    } else if exec.as_ref().map(|e| e.learn).unwrap_or(false) {
        if let Some(e) = &exec {
            if let Ok(mut log) = e.learn_log.lock() {
                log.push(format!(
                    "registry_{} = \"{}\"",
                    access_str,
                    canonical.replace('\\', "/")
                ));
            }
            let _ = &e.id;
        }
        broker.audit(
            Some(&sandbox.id),
            Some(&image),
            "registry_open",
            Some(&canonical),
            Some(access_str),
            Some("allow"),
            Some("learn"),
            None,
        );
        allow_write = need_write;
    } else if policy.profile.registry.on_denied == crate::profile::OnDenied::Deny {
        deny_event("deny_rule", Some("registry_on_denied=deny"));
        return Reply::Deny(STATUS_ACCESS_DENIED);
    } else {
        let outcome = approvals::request_approval(
            broker,
            sandbox,
            ApprovalSpec {
                sandbox_id: sandbox.id.clone(),
                exec_id: exec_id.clone(),
                pid,
                image: image.clone(),
                kind: "registry".into(),
                target: canonical.clone(),
                target_key,
                access: access_str.into(),
                need_write,
            },
        )
        .await;
        match outcome.decision {
            Decision::Deny | Decision::DenySession => {
                if outcome.by.is_empty() {
                    deny_event("declined", None);
                }
                return Reply::Deny(STATUS_ACCESS_DENIED);
            }
            Decision::AllowAlways => {
                // Registry grants are broker-duplicated; no kernel ACL change.
                if outcome.acl_applied && outcome.reason.is_empty() {
                    return Reply::Retry;
                }
                allow_write = need_write;
            }
            Decision::AllowOnce | Decision::AllowSession => {
                allow_write = need_write;
            }
        }
    }

    match open_registry_and_duplicate(
        broker,
        sandbox,
        &meta,
        &canonical,
        allow_write,
        client_proc_raw,
        &image,
        exec_id.as_deref(),
    ) {
        Ok(h) => Reply::Handle(h),
        Err(st) => {
            deny_event("open_failed", None);
            Reply::Deny(st)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn open_registry_and_duplicate(
    broker: &Arc<Broker>,
    sandbox: &Arc<Sandbox>,
    meta: &RequestMeta,
    canonical: &str,
    allow_write: bool,
    client_proc_raw: usize,
    image: &str,
    exec_id: Option<&str>,
) -> Result<u64, i32> {
    let (hive_name, rest) = match canonical.split_once('\\') {
        Some((h, r)) => (h, r),
        None => (canonical, ""),
    };
    let (root, subkey): (HKEY, String) = if hive_name.eq_ignore_ascii_case("HKLM") {
        (HKEY_LOCAL_MACHINE, rest.to_string())
    } else if hive_name.eq_ignore_ascii_case("HKCU") {
        (HKEY_CURRENT_USER, rest.to_string())
    } else if hive_name.eq_ignore_ascii_case("HKU") {
        if rest.is_empty() {
            return Err(STATUS_ACCESS_DENIED);
        }
        (HKEY_USERS, rest.to_string())
    } else {
        return Err(STATUS_ACCESS_DENIED);
    };

    let mut access = meta.desired_access;
    let wants_max = access & MAXIMUM_ALLOWED != 0;
    access &= !MAXIMUM_ALLOWED;
    if access & GENERIC_READ != 0 {
        access = (access & !GENERIC_READ) | KEY_READ;
    }
    if access & GENERIC_EXECUTE != 0 {
        access = (access & !GENERIC_EXECUTE) | KEY_READ;
    }
    if access & GENERIC_WRITE != 0 {
        access = (access & !GENERIC_WRITE) | KEY_WRITE;
    }
    if access & GENERIC_ALL != 0 {
        access = (access & !GENERIC_ALL) | KEY_ALL_ACCESS;
    }
    access &= !STRIP_ALWAYS;
    if !allow_write {
        access &= !REG_WRITE_BITS;
    }
    if wants_max {
        // MAXIMUM_ALLOWED asks for the largest access the caller may have.
        access |= if allow_write { KEY_ALL_ACCESS } else { KEY_READ };
        access &= !STRIP_ALWAYS;
    }
    if access == 0 {
        return Err(STATUS_ACCESS_DENIED);
    }

    let wsub = if subkey.is_empty() {
        None
    } else {
        Some(util::wide_null(&subkey))
    };
    let sub_ptr = wsub
        .as_ref()
        .map(|w| w.as_ptr())
        .unwrap_or(std::ptr::null());

    let create = meta.disposition == 2 && allow_write && meta.options & 0x8 == 0;
    let mut hkey: HKEY = std::ptr::null_mut();
    let err = unsafe {
        if create {
            let mut disp: u32 = 0;
            let options = (meta.options & 0x7) as u32;
            RegCreateKeyExW(
                root,
                sub_ptr,
                0,
                std::ptr::null(),
                options,
                access,
                std::ptr::null(),
                &mut hkey,
                &mut disp,
            )
        } else {
            RegOpenKeyExW(root, sub_ptr, 0, access, &mut hkey)
        }
    };
    if err != 0 {
        let st = match err {
            2 | 3 => STATUS_OBJECT_NAME_NOT_FOUND,
            5 | 6 | 1018 => STATUS_ACCESS_DENIED,
            87 => STATUS_OBJECT_NAME_INVALID,
            _ => STATUS_ACCESS_DENIED,
        };
        broker.audit(
            Some(&sandbox.id),
            Some(image),
            "registry_open",
            Some(canonical),
            None,
            Some("deny"),
            Some("win32_error"),
            Some(&format!("{err}")),
        );
        let _ = exec_id;
        return Err(st);
    }

    let mut dup: HANDLE = std::ptr::null_mut();
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            hkey as HANDLE,
            client_proc_raw as HANDLE,
            &mut dup,
            access,
            0,
            0,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if ok == 0 || dup.is_null() {
        broker.audit(
            Some(&sandbox.id),
            Some(image),
            "registry_open",
            Some(canonical),
            None,
            Some("deny"),
            Some("duplicate_failed"),
            Some(&std::io::Error::last_os_error().to_string()),
        );
        return Err(STATUS_ACCESS_DENIED);
    }
    broker.audit(
        Some(&sandbox.id),
        Some(image),
        "registry_open",
        Some(canonical),
        None,
        Some("allow"),
        Some("handle"),
        None,
    );
    Ok(dup as usize as u64)
}

fn find_exec_for_pid(broker: &Arc<Broker>, sandbox_id: &str, pid: u32) -> Option<Arc<crate::sandbox::Exec>> {
    broker
        .execs
        .lock()
        .unwrap()
        .values()
        .find(|e| e.sandbox_id == sandbox_id && e.pid == pid && !e.exited.load(Ordering::SeqCst))
        .cloned()
}

/// Decide whether a child process created inside the sandbox is injected with
/// the hook DLL. Called from the parent's NtCreateUserProcess hook.
fn handle_child_query(
    broker: &Arc<Broker>,
    sandbox: &Arc<Sandbox>,
    parent_pid: u32,
    payload: &[u8],
) -> Reply {
    if !pid_in_sandbox_job(sandbox, parent_pid) {
        return Reply::ChildSkip;
    }
    let Some((child_pid, image, cmdline)) = hook::decode_child_query(payload) else {
        return Reply::ChildSkip;
    };
    if !sandbox.policy.profile.process.inject_children {
        broker.emit(
            N_SANDBOX_EVENT,
            SandboxEvent {
                sandbox_id: sandbox.id.clone(),
                kind: "inject_skipped".into(),
                data: serde_json::json!({"image": image, "pid": child_pid, "reason": "inject_children=false"}),
            },
        );
        return Reply::ChildSkip;
    }
    let args: Vec<String> = util::split_command_line(&cmdline)
        .into_iter()
        .skip(1)
        .collect();
    match sandbox.policy.inject_mode(&image, &args) {
        InjectMode::Hook => Reply::ChildHook,
        InjectMode::Skip => {
            broker.audit(
                Some(&sandbox.id),
                Some(&image),
                "inject_skipped",
                Some(&image),
                None,
                None,
                Some("rule"),
                Some(&format!("child pid {child_pid}")),
            );
            broker.emit(
                N_SANDBOX_EVENT,
                SandboxEvent {
                    sandbox_id: sandbox.id.clone(),
                    kind: "inject_skipped".into(),
                    data: serde_json::json!({"image": image, "pid": child_pid, "reason": "rule"}),
                },
            );
            Reply::ChildSkip
        }
    }
}

fn handle_hook_event(broker: &Arc<Broker>, sandbox: &Arc<Sandbox>, msg: &str) {
    let mut parts = msg.splitn(3, '|');
    let name = parts.next().unwrap_or("");
    let image = parts.next().unwrap_or("").to_string();
    let reason = parts.next().unwrap_or("mitigation").to_string();
    if name == "inject.skipped" {
        broker.audit(
            Some(&sandbox.id),
            Some(&image),
            "inject_skipped",
            Some(&image),
            None,
            None,
            Some(&reason),
            None,
        );
        broker.emit(
            N_SANDBOX_EVENT,
            SandboxEvent {
                sandbox_id: sandbox.id.clone(),
                kind: "inject_skipped".into(),
                data: serde_json::json!({"image": image, "reason": reason}),
            },
        );
    }
}

fn map_nt_error(e: &std::io::Error) -> i32 {
    match e.raw_os_error() {
        Some(2) => STATUS_OBJECT_NAME_NOT_FOUND,
        Some(3) => STATUS_OBJECT_PATH_NOT_FOUND,
        Some(5) => STATUS_ACCESS_DENIED,
        Some(32) => STATUS_SHARING_VIOLATION,
        Some(80) | Some(183) => STATUS_OBJECT_NAME_COLLISION,
        Some(123) => STATUS_OBJECT_NAME_INVALID,
        _ => STATUS_ACCESS_DENIED,
    }
}

/// Open with the broker's token (no reparse following), re-check the decision on
/// the final path, and duplicate the handle into the client process.
#[allow(clippy::too_many_arguments)]
fn open_and_duplicate(
    broker: &Arc<Broker>,
    sandbox: &Arc<Sandbox>,
    meta: &RequestMeta,
    path: &str,
    allow_write: bool,
    probe: bool,
    client_proc_raw: usize,
    image: &str,
    exec_id: Option<&str>,
) -> Result<u64, i32> {
    // Walk every component without following reparse points.
    if let Err(e) = paths::ensure_no_reparse_parents(path) {
        let st = map_nt_error(&e);
        if st == STATUS_OBJECT_NAME_NOT_FOUND || st == STATUS_OBJECT_PATH_NOT_FOUND {
            return Err(st);
        }
        tracing::warn!(path, error = %e, "reparse component refused");
        broker.audit(
            Some(&sandbox.id),
            Some(image),
            "open",
            Some(path),
            None,
            Some("deny"),
            Some("reparse_point"),
            Some(&e.to_string()),
        );
        return Err(STATUS_ACCESS_DENIED);
    }

    // Mask the desired access.
    let mut access = meta.desired_access & !STRIP_ALWAYS;
    let wants_max = access & MAXIMUM_ALLOWED != 0;
    access &= !MAXIMUM_ALLOWED;
    if !allow_write {
        access &= !WRITE_BITS;
    }
    if wants_max {
        access |= if allow_write {
            FILE_READ_DATA
                | FILE_WRITE_DATA
                | FILE_APPEND_DATA
                | FILE_READ_EA
                | FILE_WRITE_EA
                | FILE_READ_ATTRIBUTES
                | FILE_WRITE_ATTRIBUTES
                | DELETE
                | READ_CONTROL
                | SYNCHRONIZE
        } else {
            FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES | FILE_EXECUTE | READ_CONTROL | SYNCHRONIZE
        };
    }
    if access == 0 {
        if probe {
            access = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        } else {
            return Err(STATUS_ACCESS_DENIED);
        }
    }
    access = materialize_generic_access(access);

    let disposition = match meta.disposition {
        0 => 2, // FILE_SUPERSEDE -> CREATE_ALWAYS
        1 => 3, // FILE_OPEN -> OPEN_EXISTING
        2 => 1, // FILE_CREATE -> CREATE_NEW
        3 => 4, // FILE_OPEN_IF -> OPEN_ALWAYS
        4 => 5, // FILE_OVERWRITE -> TRUNCATE_EXISTING
        5 => 2, // FILE_OVERWRITE_IF -> CREATE_ALWAYS
        _ => 3,
    };
    let mut flags: u32 = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    // NT create options bits
    if meta.options & 0x0000_0002 != 0 {
        flags |= FILE_FLAG_WRITE_THROUGH;
    }
    if meta.options & 0x0000_0004 != 0 {
        flags |= FILE_FLAG_SEQUENTIAL_SCAN;
    }
    if meta.options & 0x0000_0008 != 0 {
        flags |= FILE_FLAG_NO_BUFFERING;
    }
    if meta.options & 0x0000_0800 != 0 {
        flags |= FILE_FLAG_RANDOM_ACCESS;
    }
    if meta.options & 0x0000_1000 != 0 {
        flags |= FILE_FLAG_DELETE_ON_CLOSE;
    }

    let wpath = util::wide_null(&paths::to_long_path(path));
    let h = unsafe {
        CreateFileW(
            wpath.as_ptr(),
            access,
            meta.share_access,
            std::ptr::null(),
            disposition,
            flags,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(map_nt_error(&std::io::Error::last_os_error()));
    }
    let h = OwnedHandle(h);

    // Ensure we opened the object itself, not a reparse point.
    unsafe {
        let mut tag: FILE_ATTRIBUTE_TAG_INFO = std::mem::zeroed();
        let ok = GetFileInformationByHandleEx(
            h.0,
            windows_sys::Win32::Storage::FileSystem::FileAttributeTagInfo,
            &mut tag as *mut _ as *mut _,
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        );
        if ok == 0 || tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
    }

    // Final path re-check.
    let final_path = match paths::final_path_from_handle(h.0) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(path, error = %e, "GetFinalPathNameByHandleW failed");
            return Err(STATUS_ACCESS_DENIED);
        }
    };
    if paths::match_key(&final_path) != paths::match_key(path) {
        broker.audit(
            Some(&sandbox.id),
            Some(image),
            "open",
            Some(path),
            None,
            Some("deny"),
            Some("final_path_mismatch"),
            Some(&final_path),
        );
        return Err(STATUS_ACCESS_DENIED);
    }
    // Re-run deny rule on the final path (defense in depth).
    if let Some(rule) = sandbox.policy.deny_rule(&final_path) {
        broker.audit(
            Some(&sandbox.id),
            Some(image),
            "open",
            Some(&final_path),
            None,
            Some("deny"),
            Some("deny_rule"),
            Some(&rule),
        );
        return Err(STATUS_ACCESS_DENIED);
    }

    let mut dup: HANDLE = std::ptr::null_mut();
    let client_proc = client_proc_raw as HANDLE;
    let ok = unsafe {
        DuplicateHandle(GetCurrentProcess(), h.0, client_proc, &mut dup, access, 0, 0)
    };
    if ok == 0 {
        let e = std::io::Error::last_os_error();
        tracing::warn!(pid = meta.pid, path, error = %e, "DuplicateHandle failed");
        return Err(STATUS_ACCESS_DENIED);
    }
    broker.audit(
        Some(&sandbox.id),
        Some(image),
        "open",
        Some(&final_path),
        Some(if allow_write { "write" } else { "read" }),
        Some("allow"),
        Some(if exec_id.is_some() { "approval" } else { "broker" }),
        None,
    );
    Ok(dup as usize as u64)
}

/// Reading that also asks for the right to set timestamps, which programs use to
/// leave the last access time alone, and nothing else that writes.
fn reads_and_keeps_timestamps(access: u32) -> bool {
    access & WRITE_BITS == FILE_WRITE_ATTRIBUTES && access & (GENERIC_READ | FILE_READ_DATA) != 0
}

/// Map generic access bits to the specific rights the kernel grants, so the
/// masked mask passed to DuplicateHandle is a subset of the source handle.
fn materialize_generic_access(mut a: u32) -> u32 {
    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
    const FILE_GENERIC_EXECUTE: u32 = 0x0012_00A0;
    const GENERIC_EXECUTE: u32 = 0x2000_0000;
    if a & GENERIC_READ != 0 {
        a &= !GENERIC_READ;
        a |= FILE_GENERIC_READ;
    }
    if a & GENERIC_WRITE != 0 {
        a &= !GENERIC_WRITE;
        a |= FILE_GENERIC_WRITE;
    }
    if a & GENERIC_EXECUTE != 0 {
        a &= !GENERIC_EXECUTE;
        a |= FILE_GENERIC_EXECUTE;
    }
    if a & GENERIC_ALL != 0 {
        a &= !GENERIC_ALL;
        a |= FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
    }
    a
}

#[allow(dead_code)]
fn _unused2() {
    let _ = OPEN_EXISTING;
    let _ = util::last_error;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_read_that_may_set_timestamps_is_downgraded() {
        assert!(reads_and_keeps_timestamps(0x8010_0180)); // busybox `ls -l`
        assert!(!reads_and_keeps_timestamps(0x8010_0080), "a plain read");
        assert!(!reads_and_keeps_timestamps(0x0010_0100), "`touch` only sets timestamps");
        assert!(!reads_and_keeps_timestamps(0xC010_0180), "also writes");
        assert!(!reads_and_keeps_timestamps(0x8011_0180), "also deletes");
    }

    #[test]
    fn only_the_folder_of_the_last_probe_is_a_repeat_and_only_once() {
        let probes = RefusedProbes::default();
        assert!(!probes.repeats(1, r"w:\other"));
        probes.refused(1, r"w:\other\src");
        assert!(!probes.repeats(2, r"w:\other"), "another process");
        assert!(probes.repeats(1, r"w:\other"));
        assert!(!probes.repeats(1, r"w:\other"), "asking again is a real request");
        probes.refused(1, r"w:\other\src");
        assert!(!probes.repeats(1, r"w:\"), "not the folder itself");
        probes.refused(1, r"w:\other");
        assert!(probes.repeats(1, r"w:\"), "the root keeps its separator");
    }
}
