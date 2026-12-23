//! Outer-side JSON-RPC client for a relayed inner broker.
//!
//! Two transports are supported:
//! - stdio: the inner broker is a child process (`lowboxd --inner`) whose
//!   stdin/stdout carry JSON-RPC lines (MXC `wxc-exec --operation exec`).
//! - directory: line-oriented JSON-RPC messages are exchanged through
//!   atomically renamed files in a shared mapped folder (Windows Sandbox).

use lowbox_proto::rpc::*;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, mpsc, oneshot, watch};

pub const FILE_RELAY_POLL_MS: u64 = 15;
pub const HEARTBEAT_INTERVAL_MS: u64 = 1500;
pub const HEARTBEAT_STALE_MS: u64 = 30_000;

#[derive(Debug, Clone)]
pub enum RelayError {
    Rpc { code: i32, message: String },
    Transport(String),
}

impl RelayError {
    pub fn into_pair(self) -> (i32, String) {
        match self {
            RelayError::Rpc { code, message } => (code, message),
            RelayError::Transport(message) => (err::INTERNAL_ERROR, message),
        }
    }
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RelayError::Rpc { code, message } => write!(f, "rpc error {code}: {message}"),
            RelayError::Transport(message) => write!(f, "relay transport: {message}"),
        }
    }
}

struct Inner {
    next_id: AtomicU64,
    pending: Mutex<HashMap<u64, oneshot::Sender<Result<Value, RelayError>>>>,
    tx: mpsc::UnboundedSender<String>,
    events: broadcast::Sender<Notification>,
    closed: AtomicBool,
    close_tx: watch::Sender<bool>,
    tasks: Mutex<Vec<tokio::task::AbortHandle>>,
}

impl Inner {
    fn fail_all(&self, reason: &str) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let pending: Vec<_> = self.pending.lock().unwrap().drain().collect();
        for (_, tx) in pending {
            let _ = tx.send(Err(RelayError::Transport(reason.to_string())));
        }
        let _ = self.close_tx.send(true);
    }

    fn dispatch_line(&self, line: &str) {
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        let v: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!(error = %e, "ignoring malformed relay line");
                return;
            }
        };
        if let Some(id) = v.get("id").and_then(|i| i.as_u64()) {
            let sender = self.pending.lock().unwrap().remove(&id);
            let Some(sender) = sender else {
                return;
            };
            let res = if let Some(err) = v.get("error") {
                match serde_json::from_value::<RpcError>(err.clone()) {
                    Ok(e) => Err(RelayError::Rpc {
                        code: e.code,
                        message: e.message,
                    }),
                    Err(_) => Err(RelayError::Rpc {
                        code: err::INTERNAL_ERROR,
                        message: "malformed error".into(),
                    }),
                }
            } else {
                Ok(v.get("result").cloned().unwrap_or(Value::Null))
            };
            let _ = sender.send(res);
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
            let _ = self.events.send(n);
        }
    }
}

#[derive(Clone)]
pub struct RelayClient {
    inner: Arc<Inner>,
}

impl RelayClient {
    /// Wrap a child process's stdin/stdout as a JSON-RPC stream.
    pub fn from_stdio<R, W>(reader: R, writer: W) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let pending = Mutex::new(HashMap::new());
        let (events, _) = broadcast::channel(1024);
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let (close_tx, mut close_rx) = watch::channel(false);
        let inner = Arc::new(Inner {
            next_id: AtomicU64::new(1),
            pending,
            tx: tx.clone(),
            events,
            closed: AtomicBool::new(false),
            close_tx,
            tasks: Mutex::new(Vec::new()),
        });

        let weak_writer = Arc::downgrade(&inner);
        let writer_task = tokio::spawn(async move {
            let mut writer = writer;
            loop {
                tokio::select! {
                    changed = close_rx.changed() => {
                        if changed.is_err() || *close_rx.borrow() {
                            break;
                        }
                    }
                    line = rx.recv() => {
                        let Some(line) = line else { break };
                        let ok = async {
                            writer.write_all(line.as_bytes()).await?;
                            writer.write_all(b"\n").await?;
                            writer.flush().await
                        }
                        .await;
                        if let Err(e) = ok {
                            if let Some(inner) = weak_writer.upgrade() {
                                inner.fail_all(&format!("relay write failed: {e}"));
                            }
                            break;
                        }
                    }
                }
            }
            let _ = writer.shutdown().await;
        });
        let weak_reader = Arc::downgrade(&inner);
        let reader_task = tokio::spawn(async move {
            let mut lines = BufReader::new(reader).lines();
            loop {
                match lines.next_line().await {
                    Ok(Some(line)) => {
                        if let Some(inner) = weak_reader.upgrade() {
                            inner.dispatch_line(&line);
                        }
                    }
                    _ => break,
                }
            }
            if let Some(inner) = weak_reader.upgrade() {
                inner.fail_all("inner relay closed");
            }
        });
        {
            let mut tasks = inner.tasks.lock().unwrap();
            tasks.push(writer_task.abort_handle());
            tasks.push(reader_task.abort_handle());
        }
        Self { inner }
    }

    /// Use a mapped shared directory for bidirectional JSON-RPC line messages.
    ///
    /// Windows Sandbox mapped folders do not show host-created new directory
    /// entries after the guest first accesses the folder, but updates to
    /// pre-existing files are propagated. Both sides therefore append to two
    /// pre-created files (`in.txt` outer->inner, `out.txt` inner->outer) and
    /// read incrementally from their own offset.
    pub fn from_file_dir(dir: PathBuf) -> Self {
        let in_path = dir.join("in.txt");
        let out_path = dir.join("out.txt");
        let hb_path = dir.join("heartbeat");
        for p in [&in_path, &out_path, &hb_path] {
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p);
        }
        let pending = Mutex::new(HashMap::new());
        let (events, _) = broadcast::channel(1024);
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let (close_tx, close_rx) = watch::channel(false);
        let inner = Arc::new(Inner {
            next_id: AtomicU64::new(1),
            pending,
            tx: tx.clone(),
            events,
            closed: AtomicBool::new(false),
            close_tx,
            tasks: Mutex::new(Vec::new()),
        });

        let weak_writer = Arc::downgrade(&inner);
        let writer_path = in_path.clone();
        let mut close_rx_writer = close_rx.clone();
        let writer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = close_rx_writer.changed() => {
                        if changed.is_err() || *close_rx_writer.borrow() {
                            break;
                        }
                    }
                    line = rx.recv() => {
                        let Some(line) = line else { break };
                        let res = async {
                            let mut f = tokio::fs::OpenOptions::new()
                                .append(true)
                                .open(&writer_path)
                                .await?;
                            f.write_all(line.as_bytes()).await?;
                            f.write_all(b"\n").await?;
                            f.flush().await
                        }
                        .await;
                        if let Err(e) = res {
                            if let Some(inner) = weak_writer.upgrade() {
                                inner.fail_all(&format!("file relay write failed: {e}"));
                            }
                            break;
                        }
                    }
                }
            }
        });

        let weak_reader = Arc::downgrade(&inner);
        let reader_path = out_path;
        let reader_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncSeekExt};
            let mut offset: u64 = 0;
            let mut buf = String::new();
            loop {
                let mut read_any = false;
                if let Ok(mut f) = tokio::fs::File::open(&reader_path).await {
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
                            if let Some(inner) = weak_reader.upgrade() {
                                inner.dispatch_line(&line);
                            }
                        }
                    }
                }
                if !read_any {
                    tokio::time::sleep(Duration::from_millis(FILE_RELAY_POLL_MS)).await;
                }
            }
        });

        let hb_path_hb = hb_path;
        let mut close_rx_hb = close_rx.clone();
        let heartbeat_task = tokio::spawn(async move {
            loop {
                if *close_rx_hb.borrow() {
                    break;
                }
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                let _ = tokio::fs::write(&hb_path_hb, stamp.to_string()).await;
                tokio::select! {
                    changed = close_rx_hb.changed() => {
                        if changed.is_err() || *close_rx_hb.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(HEARTBEAT_INTERVAL_MS)) => {}
                }
            }
        });

        {
            let mut tasks = inner.tasks.lock().unwrap();
            tasks.push(writer_task.abort_handle());
            tasks.push(reader_task.abort_handle());
            tasks.push(heartbeat_task.abort_handle());
        }
        Self { inner }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Notification> {
        self.inner.events.subscribe()
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }

    pub async fn request_raw(
        &self,
        method: &str,
        params: impl serde::Serialize,
    ) -> Result<Value, RelayError> {
        if self.is_closed() {
            return Err(RelayError::Transport("inner relay closed".into()));
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.inner.pending.lock().unwrap().insert(id, tx);
        let line = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();
        if self.inner.tx.send(line).is_err() {
            self.inner.pending.lock().unwrap().remove(&id);
            return Err(RelayError::Transport("inner relay writer stopped".into()));
        }
        match rx.await {
            Ok(res) => res,
            Err(_) => Err(RelayError::Transport("inner relay closed".into())),
        }
    }

    pub async fn request<T: DeserializeOwned>(
        &self,
        method: &str,
        params: impl serde::Serialize,
    ) -> Result<T, RelayError> {
        let v = self.request_raw(method, params).await?;
        serde_json::from_value(v)
            .map_err(|e| RelayError::Transport(format!("decode {method} response: {e}")))
    }

    pub async fn hello(&self, name: &str) -> Result<HelloResult, RelayError> {
        self.request(
            M_HELLO,
            HelloParams {
                client: name.into(),
                version: lowbox_proto::PROTOCOL_VERSION,
                wants: vec!["approve".into(), "observe".into()],
            },
        )
        .await
    }

    pub fn close(&self) {
        self.inner.fail_all("relay client closed");
        let tasks: Vec<_> = self.inner.tasks.lock().unwrap().drain(..).collect();
        for t in tasks {
            t.abort();
        }
    }
}

impl Drop for RelayClient {
    fn drop(&mut self) {
        if Arc::strong_count(&self.inner) == 1 {
            self.close();
        }
    }
}
