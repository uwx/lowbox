//! JSON-RPC 2.0 API types for the lowboxd named pipe.
//!
//! One JSON message per line, UTF-8, no embedded newlines.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const M_HELLO: &str = "hello";
pub const M_SANDBOX_CREATE: &str = "sandbox.create";
pub const M_SANDBOX_DESTROY: &str = "sandbox.destroy";
pub const M_SANDBOX_LIST: &str = "sandbox.list";
pub const M_EXEC_START: &str = "exec.start";
pub const M_EXEC_WRITE: &str = "exec.write";
pub const M_EXEC_CLOSE_STDIN: &str = "exec.close_stdin";
pub const M_EXEC_RESIZE: &str = "exec.resize";
pub const M_EXEC_KILL: &str = "exec.kill";
pub const M_EXEC_WAIT: &str = "exec.wait";
pub const M_GRANT_LIST: &str = "grant.list";
pub const M_GRANT_ADD: &str = "grant.add";
pub const M_GRANT_REVOKE: &str = "grant.revoke";
pub const M_USERS_LIST: &str = "users.list";
pub const M_USERS_PRUNE: &str = "users.prune";
pub const M_APPROVAL_LIST: &str = "approval.list";
pub const M_APPROVAL_RESPOND: &str = "approval.respond";
pub const M_DESKTOP_SCREENSHOT: &str = "desktop.screenshot";
pub const M_DESKTOP_INPUT: &str = "desktop.input";

// Notifications (server -> client)
pub const N_EXEC_OUTPUT: &str = "exec.output";
pub const N_EXEC_EXIT: &str = "exec.exit";
pub const N_APPROVAL_REQUEST: &str = "approval.request";
pub const N_APPROVAL_RESOLVED: &str = "approval.resolved";
pub const N_ACCESS_DENIED: &str = "access.denied";
pub const N_SANDBOX_EVENT: &str = "sandbox.event";

/// Standard JSON-RPC error codes plus lowbox-specific ones.
pub mod err {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;
    pub const UNAUTHORIZED: i32 = -32000;
    pub const NOT_FOUND: i32 = -32001;
    pub const CONFLICT: i32 = -32002;
    pub const UNSUPPORTED: i32 = -32003;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: Some(result),
            error: None,
        }
    }
    pub fn err(id: Value, code: i32, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(RpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notification {
    pub jsonrpc: String,
    pub method: String,
    pub params: Value,
}

impl Notification {
    pub fn new(method: &str, params: impl Serialize) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            method: method.into(),
            params: serde_json::to_value(params).unwrap_or(Value::Null),
        }
    }
}

// ---------------------------------------------------------------------------
// hello

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloParams {
    #[serde(default)]
    pub client: String,
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub wants: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloResult {
    pub server_version: String,
    pub features: Vec<String>,
    pub granted: Vec<String>,
}

// ---------------------------------------------------------------------------
// sandbox.*

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SandboxCreateParams {
    /// Profile name (resolved under %ProgramData%\lowbox\profiles or as a path).
    #[serde(default)]
    pub profile: Option<String>,
    /// Inline profile, TOML or JSON.
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
}

/// A temporary MXC agent account, as seen by `lowbox users list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EphemeralUserInfo {
    pub name: String,
    pub sid: String,
    pub disabled: bool,
    /// This account is recorded in the broker's `created-users.json`.
    pub recorded: bool,
    pub profile: String,
    pub in_use: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsersListResult {
    pub users: Vec<EphemeralUserInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsersPruneParams {
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPruneOutcome {
    pub name: String,
    pub sid: String,
    /// `removed`, `would_remove`, `skipped` or `error`.
    pub action: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsersPruneResult {
    pub outcomes: Vec<UserPruneOutcome>,
    pub removed: usize,
    pub skipped: usize,
    pub errors: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxCreateResult {
    pub sandbox_id: String,
    pub container_sid: String,
    pub home: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SandboxDestroyParams {
    pub sandbox_id: String,
    #[serde(default)]
    pub keep_home: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SandboxListParams {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxInfo {
    pub sandbox_id: String,
    pub name: String,
    pub profile: String,
    pub tier: String,
    pub host: String,
    pub state: String,
    pub workspace: String,
    pub container_sid: String,
    pub home: String,
    pub exec_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxListResult {
    pub sandboxes: Vec<SandboxInfo>,
}

// ---------------------------------------------------------------------------
// exec.*

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtySpec {
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExecStartParams {
    pub sandbox_id: String,
    #[serde(default)]
    pub argv: Option<Vec<String>>,
    #[serde(default)]
    pub command_line: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// "pipe" (default) or "null"
    #[serde(default)]
    pub stdin: Option<String>,
    #[serde(default)]
    pub pty: Option<PtySpec>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub learn: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecStartResult {
    pub exec_id: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecWriteParams {
    pub exec_id: String,
    /// base64 encoded bytes
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecCloseStdinParams {
    pub exec_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResizeParams {
    pub exec_id: String,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecKillParams {
    pub exec_id: String,
    #[serde(default = "default_true")]
    pub tree: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecWaitParams {
    pub exec_id: String,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecExit {
    pub exec_id: String,
    pub code: i32,
    /// exited | timeout | killed | job_limit
    pub reason: String,
    pub cpu_ms: u64,
    pub peak_mem_mb: u64,
}

pub type ExecWaitResult = ExecExit;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecAck {
    pub ok: bool,
}

// ---------------------------------------------------------------------------
// grants

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GrantListParams {
    pub sandbox_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    pub grant_id: String,
    /// file | network
    pub kind: String,
    /// path or host:port pattern
    pub target: String,
    /// read | write | connect
    pub access: String,
    /// session | always
    pub scope: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantListResult {
    pub session: Vec<Grant>,
    pub always: Vec<Grant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantAddParams {
    pub sandbox_id: String,
    /// file | network
    pub kind: String,
    pub target: String,
    /// read | write | connect
    pub access: String,
    /// session | always
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantAddResult {
    pub grant_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantRevokeParams {
    pub grant_id: String,
}

// ---------------------------------------------------------------------------
// approvals

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Deny,
    DenySession,
    AllowOnce,
    AllowSession,
    AllowAlways,
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Deny => "deny",
            Decision::DenySession => "deny_session",
            Decision::AllowOnce => "allow_once",
            Decision::AllowSession => "allow_session",
            Decision::AllowAlways => "allow_always",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "deny" => Some(Self::Deny),
            "deny_session" => Some(Self::DenySession),
            "allow_once" => Some(Self::AllowOnce),
            "allow_session" => Some(Self::AllowSession),
            "allow_always" => Some(Self::AllowAlways),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApprovalListParams {
    /// Optional sandbox filter; omit to list every pending request visible to
    /// the approver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalListResult {
    pub requests: Vec<ApprovalRequestEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRespondParams {
    pub request_id: String,
    pub decision: Decision,
    #[serde(default)]
    pub widen_to: Option<String>,
}

// ---------------------------------------------------------------------------
// desktop.* (own-session hosts only)

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopScreenshotParams {
    pub sandbox_id: String,
    #[serde(default)]
    pub source: ScreenshotSource,
}

/// Where a screenshot's pixels come from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenshotSource {
    /// Windows painted through GDI, with captured GPU frames over them.
    #[default]
    Composed,
    /// Only what each window paints through GDI.
    Gdi,
    /// Only the frames GPU programs presented.
    Gpu,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopWindow {
    pub title: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub focused: bool,
    /// Graphics API of the frames captured from this window, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopScreenshot {
    /// base64 encoded PNG of the whole session screen
    pub data: String,
    pub width: i32,
    pub height: i32,
    /// Visible windows of this sandbox.
    pub windows: Vec<DesktopWindow>,
    /// Advice about what is on screen, for whoever reads the picture.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DesktopInputParams {
    pub sandbox_id: String,
    /// move | click | double_click | drag | scroll | type | key
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_x: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_y: Option<i32>,
    /// left (default) | right | middle
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub button: Option<String>,
    /// Wheel notches; positive scrolls up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Chord such as `ctrl+s`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<String>,
}

// ---------------------------------------------------------------------------
// notifications

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecOutputEvent {
    pub exec_id: String,
    /// stdout | stderr | pty
    pub stream: String,
    /// base64 encoded bytes
    pub data: String,
    pub seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecExitEvent {
    pub exec_id: String,
    pub code: i32,
    pub reason: String,
    pub cpu_ms: u64,
    pub peak_mem_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequestEvent {
    pub request_id: String,
    pub sandbox_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec_id: Option<String>,
    pub pid: u32,
    pub image: String,
    /// file | registry | network
    pub kind: String,
    pub target: String,
    /// read | write | connect
    pub access: String,
    /// RFC3339 UTC timestamp
    pub deadline: String,
    /// True when this is a coalesced summary of many open requests.
    #[serde(default, skip_serializing_if = "is_false")]
    pub summary: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u32>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalResolvedEvent {
    pub request_id: String,
    pub decision: String,
    pub by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessDeniedEvent {
    pub request_id: String,
    pub sandbox_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exec_id: Option<String>,
    pub pid: u32,
    pub image: String,
    pub kind: String,
    pub target: String,
    pub access: String,
    /// deny_rule | probe | timeout | declined | denied
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxEvent {
    pub sandbox_id: String,
    /// process_start | process_exit | limit_hit | inject_skipped | profile_suggested | ...
    pub kind: String,
    #[serde(flatten)]
    pub data: Value,
}

// ---------------------------------------------------------------------------
// envelope helpers

pub fn request(id: u64, method: &str, params: impl Serialize) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
    .to_string()
}

pub fn notify(method: &str, params: impl Serialize) -> Notification {
    Notification::new(method, params)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_roundtrip() {
        for d in [
            Decision::Deny,
            Decision::DenySession,
            Decision::AllowOnce,
            Decision::AllowSession,
            Decision::AllowAlways,
        ] {
            let s = serde_json::to_string(&d).unwrap();
            assert_eq!(s, format!("\"{}\"", d.as_str()));
            let back: Decision = serde_json::from_str(&s).unwrap();
            assert_eq!(d, back);
        }
    }

    #[test]
    fn exec_start_accepts_argv() {
        let p: ExecStartParams = serde_json::from_str(
            r#"{"sandbox_id":"sb_1","argv":["cargo","build"],"cwd":"${WORKSPACE}","stdin":"null","timeout_ms":600000}"#,
        )
        .unwrap();
        assert_eq!(p.argv.unwrap(), vec!["cargo", "build"]);
        assert_eq!(p.timeout_ms, Some(600_000));
    }

    #[test]
    fn request_envelope() {
        let line = request(1, M_EXEC_START, serde_json::json!({"sandbox_id":"sb"}));
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], 1);
        assert_eq!(v["method"], "exec.start");
    }

    #[test]
    fn error_response_shape() {
        let r = RpcResponse::err(Value::from(7), err::NOT_FOUND, "nope", None);
        let v = serde_json::to_value(&r).unwrap();
        assert!(v.get("result").is_none());
        assert_eq!(v["error"]["code"], err::NOT_FOUND);
    }
}
