//! Small Win32 / formatting helpers shared across lowboxd.

use std::ffi::c_void;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, PSID, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub fn wide_null(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

/// Decode NUL-terminated UTF-16 starting at `p`.
pub unsafe fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
        if len > 32768 {
            break;
        }
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
}

pub fn from_wide_buf(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn sid_to_string(psid: PSID) -> Result<String, String> {
    if psid.is_null() {
        return Err("null sid".into());
    }
    unsafe {
        let mut ptr: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(psid, &mut ptr) == 0 {
            return Err(format!("ConvertSidToStringSidW: {}", std::io::Error::last_os_error()));
        }
        let s = from_wide_ptr(ptr);
        LocalFree(ptr as *mut c_void);
        Ok(s)
    }
}

/// Convert a string SID to an owned buffer preserving the binary SID layout.
pub fn string_to_sid(sid: &str) -> Result<SidBuf, String> {
    let w = wide_null(sid);
    unsafe {
        let mut psid: PSID = std::ptr::null_mut();
        if ConvertStringSidToSidW(w.as_ptr(), &mut psid) == 0 {
            return Err(format!(
                "invalid SID {sid:?}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let len = windows_sys::Win32::Security::GetLengthSid(psid) as usize;
        let mut bytes = vec![0u8; len];
        std::ptr::copy_nonoverlapping(psid as *const u8, bytes.as_mut_ptr(), len);
        LocalFree(psid as *mut c_void);
        Ok(SidBuf(bytes))
    }
}

#[derive(Debug, Clone)]
pub struct SidBuf(pub Vec<u8>);

impl SidBuf {
    pub fn as_psid(&self) -> PSID {
        self.0.as_ptr() as PSID
    }
}

pub fn current_user_sid() -> Result<String, String> {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(format!("OpenProcessToken: {}", std::io::Error::last_os_error()));
        }
        let mut needed = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        );
        CloseHandle(token);
        if ok == 0 {
            return Err(format!("GetTokenInformation: {}", std::io::Error::last_os_error()));
        }
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        sid_to_string(tu.User.Sid)
    }
}

pub fn random_id(prefix: &str) -> String {
    format!("{}_{:08x}", prefix, rand::random::<u32>())
}

/// RFC3339 UTC timestamp without sub-second precision.
pub fn rfc3339(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Howard Hinnant's days-from-civil inverse.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn now_rfc3339() -> String {
    rfc3339(SystemTime::now())
}

pub fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("LOWBOX_DATA_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    let pd = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
    PathBuf::from(pd).join("lowbox")
}

pub fn profiles_dir() -> PathBuf {
    data_dir().join("profiles")
}

pub fn state_db_path() -> PathBuf {
    data_dir().join("state.db")
}

pub fn clients_toml_path() -> PathBuf {
    data_dir().join("clients.toml")
}

pub fn local_app_data() -> PathBuf {
    std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let up = std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\Default".into());
            PathBuf::from(up).join("AppData").join("Local")
        })
}

pub fn user_profile() -> String {
    std::env::var("USERPROFILE").unwrap_or_default()
}

pub fn system_root() -> String {
    std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())
}

pub fn program_files() -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(p) = std::env::var("ProgramFiles") {
        v.push(p);
    }
    if let Ok(p) = std::env::var("ProgramFiles(x86)") {
        v.push(p);
    }
    v
}

pub fn encode_b64(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn decode_b64(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| format!("base64: {e}"))
}

/// Split a Windows command line into argv using CommandLineToArgvW (falling
/// back to whitespace splitting only if the API fails).
pub fn split_command_line(cmdline: &str) -> Vec<String> {
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;
    let w = wide_null(cmdline);
    let mut argc = 0i32;
    let argv = unsafe { CommandLineToArgvW(w.as_ptr(), &mut argc) };
    if argv.is_null() || argc <= 0 {
        return cmdline.split_whitespace().map(|s| s.to_string()).collect();
    }
    let mut out = Vec::with_capacity(argc as usize);
    for i in 0..argc as usize {
        let p = unsafe { *argv.add(i) };
        out.push(unsafe { from_wide_ptr(p) });
    }
    unsafe { LocalFree(argv as *mut c_void) };
    out
}

pub fn last_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

pub fn hresult_from_win32(code: u32) -> i32 {
    if code == 0 {
        0
    } else {
        ((code & 0xFFFF) | 0x8007_0000) as i32
    }
}

pub fn hr_failed(hr: i32) -> bool {
    hr < 0
}

/// Maximum path length we accept from the hook.
pub const MAX_PATH_CHARS: usize = 32767;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(UNIX_EPOCH + std::time::Duration::from_secs(1_767_225_600)), "2026-01-01T00:00:00Z");
    }

    #[test]
    fn sids() {
        let u = current_user_sid().unwrap();
        assert!(u.starts_with("S-1-"));
        let s = string_to_sid("S-1-15-2-1").unwrap();
        assert_eq!(sid_to_string(s.as_psid()).unwrap(), "S-1-15-2-1");
        assert!(string_to_sid("not-a-sid").is_err());
    }
}

#[cfg(test)]
mod cmdline_tests {
    #[test]
    fn command_line_to_argv_handles_quotes() {
        let a = super::split_command_line(r#"cmd /c "echo hello world" plain"#);
        assert_eq!(a, vec!["cmd", "/c", "echo hello world", "plain"]);
        let b = super::split_command_line(r#""C:\Program Filespp.exe" arg"#);
        assert_eq!(b, vec![r"C:\Program Filespp.exe", "arg"]);
    }
}
