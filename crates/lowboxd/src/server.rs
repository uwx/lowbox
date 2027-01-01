//! JSON-RPC 2.0 named-pipe server for client connections, plus named-pipe
//! creation helpers.

use std::os::windows::io::AsRawHandle;
use std::sync::Arc;

use lowbox_proto::rpc::*;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::NamedPipeServer;

use crate::broker::{Broker, ClientInfo};
use crate::paths::OwnedHandle;

/// Create one overlapped named-pipe instance with a specific DACL (SDDL).
pub fn create_pipe_instance(
    name: &str,
    sddl: &str,
    first: bool,
) -> std::io::Result<OwnedHandle> {
    use windows_sys::Win32::Foundation::{LocalFree, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    let wname = crate::util::wide_null(name);
    let wsddl = crate::util::wide_null(sddl);
    unsafe {
        let mut psd: *mut std::ffi::c_void = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wsddl.as_ptr(),
            1,
            &mut psd,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: psd,
            bInheritHandle: 0,
        };
        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let h = CreateNamedPipeW(
            wname.as_ptr(),
            open_mode,
            pipe_mode,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            &sa,
        );
        let err = std::io::Error::last_os_error();
        LocalFree(psd);
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return Err(err);
        }
        Ok(OwnedHandle(h))
    }
}

fn client_pipe_sddl(broker: &Broker) -> String {
    let mut s = format!("D:P(A;;GA;;;{})(A;;GA;;;SY)", broker.user_sid);
    // Additional SIDs from %ProgramData%\lowbox\clients.toml (sids = ["S-1-..."]).
    let path = broker.data_dir.join("clients.toml");
    if let Ok(text) = std::fs::read_to_string(&path) {
        #[derive(serde::Deserialize, Default)]
        struct Clients {
            #[serde(default)]
            sids: Vec<String>,
        }
        match toml::from_str::<Clients>(&text) {
            Ok(c) => {
                for sid in c.sids {
                    if crate::util::string_to_sid(&sid).is_ok() {
                        s.push_str(&format!("(A;;GA;;;{sid})"));
                    } else {
                        tracing::warn!("ignoring invalid SID {sid:?} in clients.toml");
                    }
                }
            }
            Err(e) => tracing::warn!("malformed clients.toml: {e}"),
        }
    }
    s
}

/// Accept client connections forever on `pipe_name` (or the per-user default).
pub async fn run_pipe_server(
    broker: Arc<Broker>,
    pipe_override: Option<String>,
) -> Result<(), String> {
    let pipe_name = pipe_override.unwrap_or_else(|| {
        std::env::var("LOWBOX_PIPE")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| lowbox_proto::pipe_name_for_user_sid(&broker.user_sid))
    });
    let sddl = client_pipe_sddl(&broker);
    let first = create_pipe_instance(&pipe_name, &sddl, true).map_err(|e| {
        format!("cannot create client pipe {pipe_name}: {e} (is another lowboxd running?)")
    })?;
    tracing::info!("listening on {pipe_name}");
    let mut pending: Option<OwnedHandle> = Some(first);
    loop {
        let handle = match pending.take() {
            Some(h) => h,
            None => match create_pipe_instance(&pipe_name, &sddl, false) {
                Ok(h) => h,
                Err(e) => {
                    tracing::warn!("pipe instance create failed: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let server = match unsafe { NamedPipeServer::from_raw_handle(handle.into_raw() as _) } {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("pipe wrap failed: {e}");
                continue;
            }
        };
        if let Err(e) = server.connect().await {
            tracing::debug!("pipe connect ended: {e}");
            continue;
        }
        // Pre-create the next instance so another client can connect immediately.
        if let Ok(next) = create_pipe_instance(&pipe_name, &sddl, false) {
            pending = Some(next);
        }
        let b = broker.clone();
        tokio::spawn(async move {
            handle_client(server, b).await;
        });
    }
}

fn spawn_event_forwarder(
    broker: Arc<Broker>,
    client_id: u64,
    tx: tokio::sync::mpsc::UnboundedSender<String>,
) -> tokio::task::JoinHandle<()> {
    let mut ev_rx = broker.events.subscribe();
    let ev_broker = broker;
    tokio::spawn(async move {
        loop {
            match ev_rx.recv().await {
                Ok(n) => {
                    if n.method == N_APPROVAL_REQUEST || n.method == N_APPROVAL_RESOLVED {
                        continue;
                    }
                    if let Some(sid) = n.params.get("sandbox_id").and_then(|v| v.as_str()) {
                        if !ev_broker.can_see_sandbox(client_id, sid) {
                            continue;
                        }
                    }
                    if let Ok(line) = serde_json::to_string(&n) {
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    })
}

async fn handle_client(server: NamedPipeServer, broker: Arc<Broker>) {
    let client_id = broker.next_client_id();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    broker.register_client(ClientInfo {
        id: client_id,
        name: String::new(),
        version: 0,
        wants_approve: false,
        wants_observe: false,
        tx: tx.clone(),
    });
    let raw = server.as_raw_handle();
    let _ = raw;

    let (read_half, mut write_half) = tokio::io::split(server);

    // Writer task.
    let writer_tx = tx.clone();
    let writer_task = tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            if write_half.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if write_half.write_all(b"\n").await.is_err() {
                break;
            }
            if write_half.flush().await.is_err() {
                break;
            }
        }
        let _ = writer_tx;
    });

    // Event forwarding task (broadcast notifications only; approvals are sent
    // directly by the approval coordinator).
    let ev_task = spawn_event_forwarder(broker.clone(), client_id, tx.clone());

    // Reader loop.
    let mut hello_done = false;
    let mut lines = BufReader::new(read_half).lines();
    loop {
        match lines.next_line().await {
            Ok(Some(line)) => {
                if line.trim().is_empty() {
                    continue;
                }
                // These wait on a process or a guest boot. Serving them inline
                // would hold back `approval.respond` on the same connection,
                // which the waited-on process may itself be blocked on. All
                // other methods stay in order (stdin writes depend on it).
                let blocking = serde_json::from_str::<RpcRequest>(&line)
                    .is_ok_and(|r| {
                        [M_EXEC_WAIT, M_SANDBOX_CREATE, M_DESKTOP_INPUT].contains(&r.method.as_str())
                    });
                if hello_done && blocking {
                    let broker = broker.clone();
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let mut hello_done = true;
                        if let Some(resp) = handle_line(&broker, client_id, &line, &mut hello_done).await {
                            let _ = tx.send(resp);
                        }
                    });
                    continue;
                }
                let resp = handle_line(&broker, client_id, &line, &mut hello_done).await;
                if let Some(resp) = resp {
                    let _ = tx.send(resp);
                }
            }
            _ => break,
        }
    }

    ev_task.abort();
    broker.remove_client(client_id);
    drop(tx);
    let _ = writer_task.await;
}

async fn handle_line(
    broker: &Arc<Broker>,
    client_id: u64,
    line: &str,
    hello_done: &mut bool,
) -> Option<String> {
    let req: RpcRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            return Some(
                serde_json::to_string(&RpcResponse::err(
                    Value::Null,
                    err::PARSE_ERROR,
                    format!("parse error: {e}"),
                    None,
                ))
                .ok()?,
            );
        }
    };
    let id = req.id.clone().unwrap_or(Value::Null);
    let resp = match dispatch(broker, client_id, &req, hello_done).await {
        Ok(v) => RpcResponse::ok(id.clone(), v),
        Err((code, msg)) => RpcResponse::err(id.clone(), code, msg, None),
    };
    if req.id.is_none() {
        return None;
    }
    serde_json::to_string(&resp).ok()
}


/// Serve one JSON-RPC client over stdio (`lowboxd --inner` for MXC stdio relay).
pub async fn run_stdio(broker: Arc<Broker>) -> Result<(), String> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let client_id = broker.next_client_id();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    broker.register_client(ClientInfo {
        id: client_id,
        name: String::new(),
        version: 0,
        wants_approve: false,
        wants_observe: false,
        tx: tx.clone(),
    });
    let writer_tx = tx.clone();
    let writer_task = tokio::spawn(async move {
        let mut out = tokio::io::stdout();
        while let Some(line) = rx.recv().await {
            if out.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if out.write_all(b"\n").await.is_err() {
                break;
            }
            if out.flush().await.is_err() {
                break;
            }
        }
        let _ = writer_tx;
    });
    let ev_task = spawn_event_forwarder(broker.clone(), client_id, tx.clone());

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut hello_done = false;
    loop {
        match lines.next_line().await {
            Ok(Some(line)) => {
                if line.trim().is_empty() {
                    continue;
                }
                if !hello_done {
                    if let Some(resp) =
                        handle_line(&broker, client_id, &line, &mut hello_done).await
                    {
                        let _ = tx.send(resp);
                    }
                } else {
                    let b = broker.clone();
                    let tx2 = tx.clone();
                    tokio::spawn(async move {
                        let mut hd = true;
                        if let Some(resp) = handle_line(&b, client_id, &line, &mut hd).await {
                            let _ = tx2.send(resp);
                        }
                    });
                }
            }
            _ => break,
        }
    }
    ev_task.abort();
    broker.remove_client(client_id);
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

/// Serve one JSON-RPC client through a shared mapped folder (`lowboxd --inner
/// --relay-dir <dir>` inside Windows Sandbox).
pub async fn run_file_relay(broker: Arc<Broker>, dir: std::path::PathBuf) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let in_file = dir.join("in.txt");
    let out_file = dir.join("out.txt");
    for p in [&in_file, &out_file, &dir.join("heartbeat")] {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .map_err(|e| format!("open relay file {}: {e}", p.display()))?;
    }
    let client_id = broker.next_client_id();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    broker.register_client(ClientInfo {
        id: client_id,
        name: String::new(),
        version: 0,
        wants_approve: false,
        wants_observe: false,
        tx: tx.clone(),
    });
    let writer_tx = tx.clone();
    let writer_out = out_file.clone();
    let writer_task = tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            let res = async {
                let mut f = tokio::fs::OpenOptions::new()
                    .append(true)
                    .open(&writer_out)
                    .await?;
                f.write_all(line.as_bytes()).await?;
                f.write_all(b"\n").await?;
                f.flush().await
            }
            .await;
            if res.is_err() {
                break;
            }
        }
        let _ = writer_tx;
    });
    let ev_task = spawn_event_forwarder(broker.clone(), client_id, tx.clone());

    let mut offset: u64 = 0;
    let mut buf = String::new();
    let mut hello_done = false;
    let mut last_hb_check = std::time::Instant::now();
    let hb_path = dir.join("heartbeat");
    loop {
        if last_hb_check.elapsed() >= std::time::Duration::from_secs(5) {
            last_hb_check = std::time::Instant::now();
            if let Ok(text) = tokio::fs::read_to_string(&hb_path).await {
                if let Ok(hb_ms) = text.trim().parse::<u128>() {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis())
                        .unwrap_or(0);
                    if now_ms.saturating_sub(hb_ms)
                        > crate::relay::HEARTBEAT_STALE_MS as u128
                    {
                        tracing::warn!("file relay heartbeat stale; exiting inner broker");
                        break;
                    }
                }
            }
        }
        let mut read_any = false;
        if let Ok(mut f) = tokio::fs::File::open(&in_file).await {
            let mut data = Vec::new();
            if f.seek(std::io::SeekFrom::Start(offset)).await.is_ok()
                && f.read_to_end(&mut data).await.is_ok()
                && !data.is_empty()
            {
                offset += data.len() as u64;
                read_any = true;
                buf.push_str(&String::from_utf8_lossy(&data));
                while let Some(pos) = buf.find('\n') {
                    let line = buf[..pos].trim_end_matches('\r').to_string();
                    buf.drain(..=pos);
                    if line.trim().is_empty() {
                        continue;
                    }
                    if !hello_done {
                        if let Some(resp) =
                            handle_line(&broker, client_id, &line, &mut hello_done).await
                        {
                            let _ = tx.send(resp);
                        }
                    } else {
                        let b = broker.clone();
                        let tx2 = tx.clone();
                        tokio::spawn(async move {
                            let mut hd = true;
                            if let Some(resp) = handle_line(&b, client_id, &line, &mut hd).await {
                                let _ = tx2.send(resp);
                            }
                        });
                    }
                }
            }
        }
        if !read_any {
            tokio::time::sleep(std::time::Duration::from_millis(crate::relay::FILE_RELAY_POLL_MS))
                .await;
        }
    }
    ev_task.abort();
    broker.remove_client(client_id);
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

async fn dispatch(
    broker: &Arc<Broker>,
    client_id: u64,
    req: &RpcRequest,
    hello_done: &mut bool,
) -> Result<Value, (i32, String)> {
    let params = if req.params.is_null() {
        Value::Object(Default::default())
    } else {
        req.params.clone()
    };
    if req.method == M_HELLO {
        let p: HelloParams = serde_json::from_value(params)
            .map_err(|e| (err::INVALID_PARAMS, format!("hello: {e}")))?;
        let mut granted = Vec::new();
        for w in &p.wants {
            if w == "approve" || w == "observe" {
                if !granted.contains(w) {
                    granted.push(w.clone());
                }
            }
        }
        let wants_approve = granted.iter().any(|w| w == "approve");
        let wants_observe = granted.iter().any(|w| w == "observe");
        broker.update_client_hello(client_id, &p.client, p.version, wants_approve, wants_observe);
        *hello_done = true;
        // A late-connecting approver should receive requests that are already
        // pending instead of waiting for the next approval to be created.
        broker.notify_pending_approvals(client_id);
        let res = HelloResult {
            server_version: lowbox_proto::SERVER_VERSION.into(),
            features: vec![
                "hook".into(),
                "approvals".into(),
                "grants".into(),
                "network-proxy".into(),
                "wfp".into(),
                "lpac".into(),
                "restricted".into(),
                "conpty".into(),
                "inject-rules".into(),
                "learning".into(),
                "hosts".into(),
                "mxc-session".into(),
                "windows-sandbox".into(),
                "windows-container".into(),
            ],
            granted,
        };
        return serde_json::to_value(res).map_err(|e| (err::INTERNAL_ERROR, e.to_string()));
    }
    if !*hello_done {
        return Err((err::UNAUTHORIZED, "send hello before other methods".into()));
    }
    match req.method.as_str() {
        M_SANDBOX_CREATE => {
            let p: SandboxCreateParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("sandbox.create: {e}")))?;
            let r = broker.rpc_sandbox_create(client_id, p).await?;
            serde_json::to_value(r).map_err(|e| (err::INTERNAL_ERROR, e.to_string()))
        }
        M_SANDBOX_DESTROY => {
            let p: SandboxDestroyParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("sandbox.destroy: {e}")))?;
            broker.rpc_sandbox_destroy(client_id, p).await
        }
        M_SANDBOX_LIST => {
            let r = broker.rpc_sandbox_list(client_id);
            serde_json::to_value(r).map_err(|e| (err::INTERNAL_ERROR, e.to_string()))
        }
        M_EXEC_START => {
            let p: ExecStartParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("exec.start: {e}")))?;
            let r = broker.rpc_exec_start(client_id, p).await?;
            serde_json::to_value(r).map_err(|e| (err::INTERNAL_ERROR, e.to_string()))
        }
        M_EXEC_WRITE => {
            let p: ExecWriteParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("exec.write: {e}")))?;
            broker.rpc_exec_write(client_id, p).await?;
            Ok(serde_json::json!({"ok": true}))
        }
        M_EXEC_CLOSE_STDIN => {
            let p: ExecCloseStdinParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("exec.close_stdin: {e}")))?;
            broker.rpc_exec_close_stdin(client_id, p).await?;
            Ok(serde_json::json!({"ok": true}))
        }
        M_EXEC_RESIZE => {
            let p: ExecResizeParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("exec.resize: {e}")))?;
            broker.rpc_exec_resize(client_id, p).await?;
            Ok(serde_json::json!({"ok": true}))
        }
        M_EXEC_KILL => {
            let p: ExecKillParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("exec.kill: {e}")))?;
            broker.rpc_exec_kill(client_id, p).await?;
            Ok(serde_json::json!({"ok": true}))
        }
        M_EXEC_WAIT => {
            let p: ExecWaitParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("exec.wait: {e}")))?;
            let r = broker.rpc_exec_wait(client_id, p).await?;
            serde_json::to_value(r).map_err(|e| (err::INTERNAL_ERROR, e.to_string()))
        }
        M_GRANT_LIST => {
            let p: GrantListParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("grant.list: {e}")))?;
            let r = broker.rpc_grant_list(client_id, p).await?;
            serde_json::to_value(r).map_err(|e| (err::INTERNAL_ERROR, e.to_string()))
        }
        M_GRANT_ADD => {
            let p: GrantAddParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("grant.add: {e}")))?;
            let r = broker.rpc_grant_add(client_id, p).await?;
            serde_json::to_value(r).map_err(|e| (err::INTERNAL_ERROR, e.to_string()))
        }
        M_GRANT_REVOKE => {
            let p: GrantRevokeParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("grant.revoke: {e}")))?;
            broker.rpc_grant_revoke(client_id, p).await
        }
        M_USERS_LIST => {
            let r = broker.rpc_users_list()?;
            serde_json::to_value(r).map_err(|e| (err::INTERNAL_ERROR, e.to_string()))
        }
        M_USERS_PRUNE => {
            let p: UsersPruneParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("users.prune: {e}")))?;
            let r = broker.rpc_users_prune(p).await?;
            serde_json::to_value(r).map_err(|e| (err::INTERNAL_ERROR, e.to_string()))
        }
        M_APPROVAL_LIST => {
            let p: ApprovalListParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("approval.list: {e}")))?;
            let r = broker.rpc_approval_list(client_id, p)?;
            serde_json::to_value(r).map_err(|e| (err::INTERNAL_ERROR, e.to_string()))
        }
        M_DESKTOP_SCREENSHOT => {
            let p: DesktopScreenshotParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("desktop.screenshot: {e}")))?;
            let r = broker.rpc_desktop_screenshot(client_id, p).await?;
            serde_json::to_value(r).map_err(|e| (err::INTERNAL_ERROR, e.to_string()))
        }
        M_DESKTOP_INPUT => {
            let p: DesktopInputParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("desktop.input: {e}")))?;
            broker.rpc_desktop_input(client_id, p).await
        }
        M_APPROVAL_RESPOND => {
            let p: ApprovalRespondParams = serde_json::from_value(params)
                .map_err(|e| (err::INVALID_PARAMS, format!("approval.respond: {e}")))?;
            broker.rpc_approval_respond(client_id, p).await
        }
        other => Err((err::METHOD_NOT_FOUND, format!("unknown method {other}"))),
    }
}

