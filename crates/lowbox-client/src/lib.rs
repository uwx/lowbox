//! Typed async client for lowboxd's JSON-RPC named pipe.

use lowbox_proto::rpc::*;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::ClientOptions;
use tokio::sync::{broadcast, oneshot, Mutex};

#[derive(Debug)]
pub enum ClientError {
    Io(std::io::Error),
    Rpc(RpcError),
    Json(serde_json::Error),
    Closed,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Io(e) => write!(f, "io: {e}"),
            ClientError::Rpc(e) => write!(f, "rpc error {}: {}", e.code, e.message),
            ClientError::Json(e) => write!(f, "json: {e}"),
            ClientError::Closed => write!(f, "connection closed"),
        }
    }
}
impl std::error::Error for ClientError {}
impl From<std::io::Error> for ClientError {
    fn from(e: std::io::Error) -> Self {
        ClientError::Io(e)
    }
}
impl From<serde_json::Error> for ClientError {
    fn from(e: serde_json::Error) -> Self {
        ClientError::Json(e)
    }
}
impl From<RpcError> for ClientError {
    fn from(e: RpcError) -> Self {
        ClientError::Rpc(e)
    }
}

pub type Result<T, E = ClientError> = std::result::Result<T, E>;

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<std::result::Result<Value, RpcError>>>>>;

pub struct Client {
    writer: Mutex<tokio::io::WriteHalf<tokio::net::windows::named_pipe::NamedPipeClient>>,
    next_id: AtomicU64,
    pending: Pending,
    events: broadcast::Sender<Notification>,
    pub hello: Option<HelloResult>,
    client_name: String,
}

impl Client {
    /// Connect to `\\.\pipe\lowbox-<current user SID>` (or `LOWBOX_PIPE` if set).
    pub async fn connect_default() -> Result<Self> {
        let pipe = std::env::var("LOWBOX_PIPE").unwrap_or_else(|_| {
            let sid = current_user_sid().unwrap_or_else(|_| "unknown".into());
            lowbox_proto::pipe_name_for_user_sid(&sid)
        });
        Self::connect(&pipe).await
    }

    pub async fn connect(pipe_name: &str) -> Result<Self> {
        let mut last_err = None;
        for _ in 0..40 {
            match ClientOptions::new().open(pipe_name) {
                Ok(pipe) => return Ok(Self::from_pipe(pipe)),
                Err(e) => {
                    // ERROR_PIPE_BUSY (231) or FILE_NOT_FOUND (2): retry briefly
                    last_err = Some(e);
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
        Err(ClientError::Io(last_err.unwrap()))
    }

    fn from_pipe(pipe: tokio::net::windows::named_pipe::NamedPipeClient) -> Self {
        let (reader, writer) = tokio::io::split(pipe);
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let (events, _) = broadcast::channel(512);
        let p2 = pending.clone();
        let ev2 = events.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(reader).lines();
            loop {
                match lines.next_line().await {
                    Ok(Some(line)) => {
                        if line.trim().is_empty() {
                            continue;
                        }
                        let v: Value = match serde_json::from_str(&line) {
                            Ok(v) => v,
                            Err(_) => continue,
                        };
                        if let Some(id) = v.get("id").and_then(|i| i.as_u64()) {
                            let res = if let Some(err) = v.get("error") {
                                match serde_json::from_value::<RpcError>(err.clone()) {
                                    Ok(e) => Err(e),
                                    Err(_) => Err(RpcError {
                                        code: err::INTERNAL_ERROR,
                                        message: "malformed error".into(),
                                        data: None,
                                    }),
                                }
                            } else {
                                Ok(v.get("result").cloned().unwrap_or(Value::Null))
                            };
                            if let Some(tx) = p2.lock().await.remove(&id) {
                                let _ = tx.send(res);
                            }
                        } else if let Some(method) = v.get("method").and_then(|m| m.as_str()) {
                            let n = Notification {
                                jsonrpc: v
                                    .get("jsonrpc")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("2.0")
                                    .into(),
                                method: method.to_string(),
                                params: v.get("params").cloned().unwrap_or(Value::Null),
                            };
                            let _ = ev2.send(n);
                        }
                    }
                    _ => {
                        p2.lock().await.clear();
                        break;
                    }
                }
            }
        });
        Self {
            writer: Mutex::new(writer),
            next_id: AtomicU64::new(1),
            pending,
            events,
            hello: None,
            client_name: "lowbox-client".into(),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Notification> {
        self.events.subscribe()
    }

    pub async fn request_raw(&self, method: &str, params: impl serde::Serialize) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().await.insert(id, tx);
        let line = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();
        {
            let mut w = self.writer.lock().await;
            w.write_all(line.as_bytes()).await?;
            w.write_all(b"\n").await?;
            w.flush().await?;
        }
        match rx.await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(ClientError::Rpc(e)),
            Err(_) => Err(ClientError::Closed),
        }
    }

    pub async fn request<T: DeserializeOwned>(
        &self,
        method: &str,
        params: impl serde::Serialize,
    ) -> Result<T> {
        let v = self.request_raw(method, params).await?;
        serde_json::from_value(v).map_err(ClientError::Json)
    }

    pub async fn hello(
        &mut self,
        client: &str,
        version: u32,
        wants: &[&str],
    ) -> Result<HelloResult> {
        self.client_name = client.to_string();
        let res: HelloResult = self
            .request(
                M_HELLO,
                HelloParams {
                    client: client.into(),
                    version,
                    wants: wants.iter().map(|s| s.to_string()).collect(),
                },
            )
            .await?;
        self.hello = Some(res.clone());
        Ok(res)
    }

    pub async fn sandbox_create(&self, p: SandboxCreateParams) -> Result<SandboxCreateResult> {
        self.request(M_SANDBOX_CREATE, p).await
    }
    pub async fn sandbox_destroy(&self, p: SandboxDestroyParams) -> Result<Value> {
        self.request_raw(M_SANDBOX_DESTROY, p).await
    }
    pub async fn sandbox_list(&self) -> Result<SandboxListResult> {
        self.request(M_SANDBOX_LIST, SandboxListParams {}).await
    }
    pub async fn exec_start(&self, p: ExecStartParams) -> Result<ExecStartResult> {
        self.request(M_EXEC_START, p).await
    }
    pub async fn exec_write(&self, exec_id: &str, data: &[u8]) -> Result<()> {
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD.encode(data);
        let _: ExecAck = self
            .request(
                M_EXEC_WRITE,
                ExecWriteParams {
                    exec_id: exec_id.into(),
                    data,
                },
            )
            .await?;
        Ok(())
    }
    pub async fn exec_close_stdin(&self, exec_id: &str) -> Result<()> {
        let _: ExecAck = self
            .request(
                M_EXEC_CLOSE_STDIN,
                ExecCloseStdinParams {
                    exec_id: exec_id.into(),
                },
            )
            .await?;
        Ok(())
    }
    pub async fn exec_resize(&self, exec_id: &str, cols: u16, rows: u16) -> Result<()> {
        let _: ExecAck = self
            .request(
                M_EXEC_RESIZE,
                ExecResizeParams {
                    exec_id: exec_id.into(),
                    cols,
                    rows,
                },
            )
            .await?;
        Ok(())
    }
    pub async fn exec_kill(&self, exec_id: &str, tree: bool) -> Result<()> {
        let _: ExecAck = self
            .request(
                M_EXEC_KILL,
                ExecKillParams {
                    exec_id: exec_id.into(),
                    tree,
                },
            )
            .await?;
        Ok(())
    }
    pub async fn exec_wait(&self, exec_id: &str, timeout_ms: Option<u64>) -> Result<ExecWaitResult> {
        self.request(
            M_EXEC_WAIT,
            ExecWaitParams {
                exec_id: exec_id.into(),
                timeout_ms,
            },
        )
        .await
    }
    pub async fn grant_list(&self, sandbox_id: &str) -> Result<GrantListResult> {
        self.request(
            M_GRANT_LIST,
            GrantListParams {
                sandbox_id: sandbox_id.into(),
            },
        )
        .await
    }
    pub async fn grant_add(&self, p: GrantAddParams) -> Result<GrantAddResult> {
        self.request(M_GRANT_ADD, p).await
    }
    pub async fn grant_revoke(&self, grant_id: &str) -> Result<Value> {
        self.request_raw(
            M_GRANT_REVOKE,
            GrantRevokeParams {
                grant_id: grant_id.into(),
            },
        )
        .await
    }
    pub async fn approval_list(&self, sandbox_id: Option<String>) -> Result<ApprovalListResult> {
        self.request(
            M_APPROVAL_LIST,
            ApprovalListParams { sandbox_id },
        )
        .await
    }
    pub async fn approval_respond(&self, p: ApprovalRespondParams) -> Result<Value> {
        self.request_raw(M_APPROVAL_RESPOND, p).await
    }
    pub fn client_name(&self) -> &str {
        &self.client_name
    }
}

/// Current user's SID as a string.
pub fn current_user_sid() -> std::io::Result<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut needed = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        );
        CloseHandle(token);
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(tu.User.Sid, &mut s) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut len = 0usize;
        while *s.add(len) != 0 {
            len += 1;
        }
        let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, len));
        LocalFree(s as *mut _);
        Ok(out)
    }
}
