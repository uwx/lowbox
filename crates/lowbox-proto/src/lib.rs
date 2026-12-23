//! Wire types for lowbox.
//!
//! Three surfaces live here:
//! - JSON-RPC 2.0 client API (`rpc`)
//! - Binary hook protocol (`hook`), suitable for use inside a no_std-friendly DLL
//! - Small line protocol for the WFP helper service (`priv_ipc`)

pub mod hook;
pub mod priv_ipc;
pub mod rpc;

pub const PROTOCOL_VERSION: u32 = 1;
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const PIPE_PREFIX: &str = "lowbox";
pub const PRIV_PIPE: &str = r"\\.\pipe\lowbox-priv";

/// Default profile approval deadline in milliseconds.
pub const DEFAULT_APPROVAL_TIMEOUT_MS: u64 = 120_000;

pub fn pipe_name_for_user_sid(user_sid: &str) -> String {
    format!(r"\\.\pipe\lowbox-{}", user_sid)
}

pub fn hook_pipe_name(sandbox_id: &str) -> String {
    format!(r"\\.\pipe\lowbox-hook-{}", sandbox_id)
}
