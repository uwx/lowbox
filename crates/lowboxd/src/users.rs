//! Temporary MXC agent users: list, sign out and remove.
//!
//! MXC creates a local account for every isolation session and removes it on
//! deprovision. A broker that is force-killed or crashes can leave accounts
//! behind; these helpers find them by their name/profile and remove them via
//! the executor's `deprovision` operation (or directly when elevated).

use std::collections::BTreeSet;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use lowbox_proto::rpc::{EphemeralUserInfo, UserPruneOutcome, UsersPruneResult};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserDel, NetUserEnum, FILTER_NORMAL_ACCOUNT, MAX_PREFERRED_LENGTH,
    NERR_Success, UF_ACCOUNTDISABLE, USER_INFO_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountNameW, TokenUser, PSID, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTSEnumerateSessionsW, WTSFreeMemory, WTSLogoffSession, WTSQuerySessionInformationW,
    WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSUserName,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::Shell::DeleteProfileW;

use crate::util::{from_wide_ptr, sid_to_string, wide_null};

static RECORD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Serialize, Deserialize, Default)]
struct RecordFile {
    #[serde(default)]
    users: Vec<RecordedUser>,
}

#[derive(Serialize, Deserialize)]
struct RecordedUser {
    name: String,
    #[serde(default)]
    sid: String,
}

fn record_path(data_dir: &Path) -> PathBuf {
    data_dir.join("created-users.json")
}

fn read_record(data_dir: &Path) -> RecordFile {
    std::fs::read_to_string(record_path(data_dir))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn write_record(data_dir: &Path, file: &RecordFile) {
    if let Ok(s) = serde_json::to_vec_pretty(file) {
        let _ = std::fs::create_dir_all(data_dir);
        let _ = std::fs::write(record_path(data_dir), s);
    }
}

/// Remember an account created by the MXC executor for a sandbox session.
pub fn record_created_user(data_dir: &Path, name: &str, sid: &str) {
    if name.is_empty() {
        return;
    }
    let _g = RECORD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut file = read_record(data_dir);
    file.users.retain(|u| !u.name.eq_ignore_ascii_case(name));
    file.users.push(RecordedUser {
        name: name.to_string(),
        sid: sid.to_string(),
    });
    write_record(data_dir, &file);
}

/// Forget an account after it has been deprovisioned.
pub fn forget_created_user(data_dir: &Path, name: &str) {
    let _g = RECORD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut file = read_record(data_dir);
    let before = file.users.len();
    file.users.retain(|u| !u.name.eq_ignore_ascii_case(name));
    if file.users.len() != before {
        write_record(data_dir, &file);
    }
}

fn recorded_names(data_dir: &Path) -> BTreeSet<String> {
    let _g = RECORD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    read_record(data_dir)
        .users
        .into_iter()
        .map(|u| u.name.to_ascii_lowercase())
        .collect()
}

fn local_users() -> Result<Vec<(String, bool)>, String> {
    let mut out = Vec::new();
    let mut resume: u32 = 0;
    loop {
        let mut buf: *mut u8 = std::ptr::null_mut();
        let mut read = 0u32;
        let mut total = 0u32;
        let status = unsafe {
            NetUserEnum(
                std::ptr::null(),
                1,
                FILTER_NORMAL_ACCOUNT,
                &mut buf,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        if status != NERR_Success && status != ERROR_MORE_DATA {
            if !buf.is_null() {
                unsafe { NetApiBufferFree(buf as *const c_void) };
            }
            return Err(format!("NetUserEnum failed: {status}"));
        }
        if !buf.is_null() {
            let entries =
                unsafe { std::slice::from_raw_parts(buf as *const USER_INFO_1, read as usize) };
            for entry in entries {
                let name = unsafe { from_wide_ptr(entry.usri1_name) };
                if !name.is_empty() {
                    out.push((name, (entry.usri1_flags & UF_ACCOUNTDISABLE) != 0));
                }
            }
            unsafe { NetApiBufferFree(buf as *const c_void) };
        }
        if status == NERR_Success {
            break;
        }
    }
    Ok(out)
}

pub fn user_exists(name: &str) -> bool {
    local_users()
        .map(|users| users.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)))
        .unwrap_or(false)
}

/// MXC isolation-session account names look like `A9-A4`.
pub fn is_ephemeral_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 5
        && b[0].is_ascii_uppercase()
        && b[1].is_ascii_digit()
        && b[2] == b'-'
        && b[3].is_ascii_uppercase()
        && b[4].is_ascii_digit()
}

fn profile_dir(name: &str) -> PathBuf {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    let root = if drive.ends_with('\\') {
        drive
    } else {
        format!("{drive}\\")
    };
    PathBuf::from(root).join("Users").join(name)
}

fn lookup_sid(name: &str) -> Result<String, String> {
    let w = wide_null(name);
    let mut sid = vec![0u8; 68];
    let mut sid_len = sid.len() as u32;
    let mut domain = vec![0u16; 256];
    let mut domain_len = domain.len() as u32;
    let mut kind: SID_NAME_USE = 0;
    let ok = unsafe {
        LookupAccountNameW(
            std::ptr::null(),
            w.as_ptr(),
            sid.as_mut_ptr() as PSID,
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    };
    if ok == 0 {
        return Err(format!(
            "LookupAccountNameW({name}): {}",
            std::io::Error::last_os_error()
        ));
    }
    sid_to_string(sid.as_mut_ptr() as PSID)
}

fn process_sid(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(h, TOKEN_QUERY, &mut token) == 0 {
            CloseHandle(h);
            return None;
        }
        let mut needed = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            CloseHandle(h);
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        );
        CloseHandle(token);
        CloseHandle(h);
        if ok == 0 || buf.len() < std::mem::size_of::<TOKEN_USER>() {
            return None;
        }
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        sid_to_string(tu.User.Sid).ok()
    }
}

fn processes_for_sid(sid: &str) -> Vec<u32> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    unsafe {
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let pid = pe.th32ProcessID;
                if pid != 0 && pid != std::process::id() {
                    if let Some(s) = process_sid(pid) {
                        if s.eq_ignore_ascii_case(sid) {
                            out.push(pid);
                        }
                    }
                }
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

fn sessions_for_user(name: &str) -> Vec<u32> {
    let mut sessions: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0u32;
    if unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut sessions, &mut count) }
        == 0
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    unsafe {
        for i in 0..count as usize {
            let s = &*sessions.add(i);
            let mut buf: *mut u16 = std::ptr::null_mut();
            let mut bytes = 0u32;
            if WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                s.SessionId,
                WTSUserName,
                &mut buf,
                &mut bytes,
            ) != 0
            {
                let user = from_wide_ptr(buf);
                WTSFreeMemory(buf as *mut c_void);
                if user.eq_ignore_ascii_case(name) {
                    out.push(s.SessionId);
                }
            }
        }
        WTSFreeMemory(sessions as *mut c_void);
    }
    out
}

/// Log off any Windows session for `name` and stop its processes.
pub fn sign_out_user(name: &str) {
    for id in sessions_for_user(name) {
        unsafe { WTSLogoffSession(WTS_CURRENT_SERVER_HANDLE, id, 1) };
    }
    if let Ok(sid) = lookup_sid(name) {
        for pid in processes_for_sid(&sid) {
            unsafe {
                let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if !h.is_null() {
                    TerminateProcess(h, 1);
                    CloseHandle(h);
                }
            }
        }
    }
}

/// The `sandboxId` the isolation-session backend uses for an agent account.
pub fn iso_sandbox_id(name: &str) -> String {
    let quoted = serde_json::to_string(name).unwrap_or_else(|_| "\"\"".into());
    let payload = format!("{{\"version\":1,\"agentUserName\":{quoted}}}");
    format!(
        "iso:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes())
    )
}

pub fn list_ephemeral_users(
    data_dir: &Path,
    live: Option<&BTreeSet<String>>,
) -> Result<Vec<EphemeralUserInfo>, String> {
    let recorded = recorded_names(data_dir);
    let broker_running = live.is_some();
    let live = live.cloned().unwrap_or_default();
    let mut out = Vec::new();
    for (name, disabled) in local_users()? {
        let profile = profile_dir(&name);
        let lower = name.to_ascii_lowercase();
        let recorded_user = recorded.contains(&lower);
        let shared = profile.join("Shared");
        let lowbox_data = shared.join("lowbox-data").is_dir();
        if !recorded_user
            && !(is_ephemeral_name(&name) && shared.is_dir() && (lowbox_data || disabled))
        {
            continue;
        }
        let Ok(sid) = lookup_sid(&name) else {
            continue;
        };
        let mut reason = None;
        if live.contains(&sid) || live.contains(&lower) {
            reason = Some("active session".to_string());
        } else if broker_running && !sessions_for_user(&name).is_empty() {
            reason = Some("signed in".to_string());
        } else if broker_running && !processes_for_sid(&sid).is_empty() {
            reason = Some("process running".to_string());
        }
        out.push(EphemeralUserInfo {
            name,
            sid,
            disabled,
            recorded: recorded_user,
            profile: profile.display().to_string(),
            in_use: reason.is_some(),
            reason,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

fn delete_user_direct(name: &str) -> Result<(), String> {
    let sid = lookup_sid(name).ok();
    let w = wide_null(name);
    let status = unsafe { NetUserDel(std::ptr::null(), w.as_ptr()) };
    if status != NERR_Success {
        return Err(format!(
            "NetUserDel({name}) failed: {status}; run elevated or provide wxc-exec.exe"
        ));
    }
    if let Some(sid) = sid {
        let profile = profile_dir(name);
        if profile.exists() {
            let wsid = wide_null(&sid);
            let wprofile = wide_null(&profile.to_string_lossy());
            let ok = unsafe { DeleteProfileW(wsid.as_ptr(), wprofile.as_ptr(), std::ptr::null()) };
            if ok == 0 {
                return Err(format!(
                    "user {name} deleted, but profile {} could not be removed: {}",
                    profile.display(),
                    std::io::Error::last_os_error()
                ));
            }
        }
    }
    Ok(())
}

/// Sign out and remove one temporary account.
pub async fn deprovision_user(
    exe: Option<&Path>,
    name: &str,
    timeout: Duration,
) -> Result<(), String> {
    if let Some(exe) = exe {
        if let Err(e) = crate::hosts::deprovision_stale_user(exe, name, timeout).await {
            tracing::warn!(user = %name, error = %e, "MXC deprovision failed");
        } else if !user_exists(name) {
            return Ok(());
        }
    }
    delete_user_direct(name)
}

/// Sign out and remove all unused temporary accounts.
pub async fn prune_unused_users(
    exe: Option<&Path>,
    data_dir: &Path,
    live: Option<&BTreeSet<String>>,
    dry_run: bool,
    timeout: Duration,
) -> Result<UsersPruneResult, String> {
    let users = list_ephemeral_users(data_dir, live)?;
    let mut outcomes = Vec::new();
    let mut removed = 0;
    let mut skipped = 0;
    let mut errors = 0;
    for u in &users {
        if u.in_use {
            skipped += 1;
            outcomes.push(UserPruneOutcome {
                name: u.name.clone(),
                sid: u.sid.clone(),
                action: "skipped".into(),
                detail: u.reason.clone(),
            });
            continue;
        }
        if dry_run {
            outcomes.push(UserPruneOutcome {
                name: u.name.clone(),
                sid: u.sid.clone(),
                action: "would_remove".into(),
                detail: None,
            });
            continue;
        }
        sign_out_user(&u.name);
        match deprovision_user(exe, &u.name, timeout).await {
            Ok(()) => {
                forget_created_user(data_dir, &u.name);
                removed += 1;
                outcomes.push(UserPruneOutcome {
                    name: u.name.clone(),
                    sid: u.sid.clone(),
                    action: "removed".into(),
                    detail: None,
                });
            }
            Err(e) => {
                errors += 1;
                outcomes.push(UserPruneOutcome {
                    name: u.name.clone(),
                    sid: u.sid.clone(),
                    action: "error".into(),
                    detail: Some(e),
                });
            }
        }
    }
    let existing: BTreeSet<String> = local_users()?
        .into_iter()
        .map(|(n, _)| n.to_ascii_lowercase())
        .collect();
    for name in recorded_names(data_dir) {
        if !existing.contains(&name) {
            forget_created_user(data_dir, &name);
        }
    }
    Ok(UsersPruneResult {
        outcomes,
        removed,
        skipped,
        errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_names_follow_the_mxc_pattern() {
        assert!(is_ephemeral_name("A9-A4"));
        assert!(is_ephemeral_name("Q6-S7"));
        assert!(!is_ephemeral_name("a9-A4"));
        assert!(!is_ephemeral_name("AA-AA"));
        assert!(!is_ephemeral_name("Maxine"));
        assert!(!is_ephemeral_name("A9-A45"));
    }

    #[test]
    fn sandbox_id_matches_the_executor_format() {
        assert_eq!(
            iso_sandbox_id("Q6-S7"),
            "iso:eyJ2ZXJzaW9uIjoxLCJhZ2VudFVzZXJOYW1lIjoiUTYtUzcifQ"
        );
    }
}
