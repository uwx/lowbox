//! Path normalization and safety checks for broker-side opens.
//!
//! Everything the broker decides on (allow, deny, grant) is computed over a
//! normalized DOS path: `\Device\HarddiskVolumeN` mapped through `QueryDosDeviceW`,
//! `\??\` and `\\?\` prefixes stripped, 8.3 names expanded, separators and
//! `.`/`..` collapsed, and `::$DATA` stripped. Device paths other than disk
//! volumes are refused.

use std::fs::File;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::sync::LazyLock;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileAttributesW, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
    GetLongPathNameW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_NAME_NORMALIZED, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, VOLUME_NAME_DOS,
};

use crate::util::{from_wide_buf, wide_null};

pub const ALL_APPLICATION_PACKAGES_SID: &str = "S-1-15-2-1";

fn device_map_cached() -> &'static Vec<(String, String)> {
    static MAP: LazyLock<Vec<(String, String)>> = LazyLock::new(load_device_map);
    &MAP
}

/// Map `\Device\HarddiskVolumeN` prefixes to drive roots via QueryDosDeviceW.
pub fn load_device_map() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let w = wide_null(&drive);
        let mut buf = [0u16; 1024];
        let n = unsafe { windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if n == 0 {
            continue;
        }
        let s = from_wide_buf(&buf[..n as usize]);
        if s.starts_with(r"\Device\") {
            out.push((s, drive));
        }
    }
    // Longest prefix first so nested mappings win.
    out.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    out
}

/// Normalize a native registry path or canonical `HKLM\\...` key path into a
/// canonical key path (`HKLM\\...`, `HKCU\\...`, `HKU\\<sid>\\...`). Unknown
/// hives (including AppContainer `\\REGISTRY\\A`) are refused.
pub fn normalize_registry_path(input: &str, user_sid: &str) -> Result<String, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("empty registry path".into());
    }
    // Registry separators are backslashes; a literal '/' is a legal key name
    // character but would be ambiguous with the glob syntax, so refuse it.
    let slash = raw.to_string();
    let trimmed = slash.trim_start_matches('\\');
    let lower = trimmed.to_ascii_lowercase();
    let (prefix, rest): (String, String);
    if lower == "registry\\machine" || lower.starts_with("registry\\machine\\") {
        prefix = "HKLM".to_string();
        rest = trimmed["registry\\machine".len()..].to_string();
    } else if lower.starts_with("registry\\user\\") {
        let after = &trimmed["registry\\user\\".len()..];
        let (sid, tail) = match after.split_once('\\') {
            Some((s, t)) => (s, format!("\\{t}")),
            None => (after, String::new()),
        };
        if sid.is_empty() {
            return Err("registry path missing user SID".into());
        }
        validate_sid(sid)?;
        if sid.eq_ignore_ascii_case(user_sid) {
            prefix = "HKCU".to_string();
        } else {
            prefix = format!("HKU\\{sid}");
        }
        rest = tail;
    } else if lower.starts_with("registry\\") {
        return Err(format!("unsupported registry hive in {input:?}"));
    } else if lower == "hklm" || lower.starts_with("hklm\\") {
        prefix = "HKLM".to_string();
        rest = trimmed["hklm".len()..].to_string();
    } else if lower == "hkcu" || lower.starts_with("hkcu\\") {
        prefix = "HKCU".to_string();
        rest = trimmed["hkcu".len()..].to_string();
    } else if lower == "hku" {
        return Err("HKU root is not a specific user hive".into());
    } else if lower.starts_with("hku\\") {
        let after = &trimmed["hku\\".len()..];
        let (sid, tail) = match after.split_once('\\') {
            Some((s, t)) => (s, format!("\\{t}")),
            None => (after, String::new()),
        };
        validate_sid(sid)?;
        prefix = format!("HKU\\{sid}");
        rest = tail;
    } else {
        return Err(format!("unrecognized registry path {input:?}"));
    }
    let rest = rest.trim_matches('\\');
    if rest.is_empty() {
        return Ok(prefix);
    }
    let parts: Vec<&str> = rest
        .split('\\')
        .filter(|part| !part.is_empty())
        .collect();
    if parts.iter().any(|p| p.contains('/')) {
        return Err(format!("registry key name may not contain '/' in {input:?}"));
    }
    if parts.is_empty() {
        return Ok(prefix);
    }
    Ok(format!("{prefix}\\{}", parts.join("\\")))
}

fn validate_sid(sid: &str) -> Result<(), String> {
    let mut parts = sid.split('-');
    if parts.next().map(|p| p.eq_ignore_ascii_case("S")).unwrap_or(false) == false {
        return Err(format!("invalid SID {sid:?}"));
    }
    let count = parts.next().and_then(|c| c.parse::<u32>().ok());
    if count.is_none() {
        return Err(format!("invalid SID {sid:?}"));
    }
    for p in parts {
        if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("invalid SID {sid:?}"));
        }
    }
    Ok(())
}

/// True if a registry grant target is too broad to persist (hive roots and
/// entire per-user hives).
pub fn registry_grant_is_protected(target: &str) -> bool {
    let norm = target.trim().replace('/', "\\");
    let mut parts: Vec<String> = Vec::new();
    for seg in norm.split('\\') {
        if seg.is_empty() {
            continue;
        }
        if seg.contains(['*', '?', '[', '{']) {
            break;
        }
        parts.push(seg.to_ascii_uppercase());
    }
    match parts.len() {
        0 => true,
        1 => matches!(parts[0].as_str(), "HKLM" | "HKCU" | "HKU"),
        2 if parts[0] == "HKU" => true,
        _ => false,
    }
}

/// Normalize a path received from the hook / broker caller into a DOS path.
pub fn normalize_nt_path(input: &str) -> Result<String, String> {
    normalize_with_map(input, device_map_cached())
}

pub fn normalize_with_map(input: &str, map: &[(String, String)]) -> Result<String, String> {
    if input.is_empty() {
        return Err("empty path".into());
    }
    if input.contains('\0') {
        return Err("NUL in path".into());
    }
    let mut p = input.replace('/', "\\");

    // Prefix handling.
    let lower = p.to_ascii_lowercase();
    if lower.starts_with(r"\\?\unc\") {
        p = format!(r"\\{}", &p[8..]);
    } else if lower.starts_with(r"\\?\globalroot") || lower.starts_with(r"\??\globalroot") {
        return Err("globalroot device path refused".into());
    } else if let Some(rest) = p.strip_prefix(r"\\?\") {
        if rest.len() >= 2 && rest.as_bytes()[1] == b':' {
            p = rest.to_string();
        } else {
            // Volume{GUID} or other device path.
            return Err(format!("device path refused: {input}"));
        }
    } else if lower.starts_with(r"\??\unc\") {
        p = format!(r"\\{}", &p[8..]);
    } else if lower.starts_with(r"\??\") {
        let rest = &p[4..];
        if rest.starts_with(r"GLOBALROOT") || rest.starts_with(r"globalroot") {
            return Err("globalroot device path refused".into());
        }
        p = rest.to_string();
    } else if lower.starts_with(r"\device\") {
        let tail = &p[8..];
        let tail_lower = tail.to_ascii_lowercase();
        if tail_lower.starts_with("mup\\") {
            p = format!(r"\\{}", &tail[4..]);
        } else if let Some((dev, drive)) = map.iter().find(|(dev, _)| {
            let d = dev.to_ascii_lowercase();
            let d = d.trim_start_matches(r"\device\");
            tail_lower == d || tail_lower.starts_with(&format!("{}\\", d))
        }) {
            let dev_lower = dev.to_ascii_lowercase();
            let dev_tail = dev_lower.trim_start_matches(r"\device\");
            p = format!("{}{}", drive, &tail[dev_tail.len()..]);
        } else {
            return Err(format!("device path refused: {input}"));
        }
    } else if lower.starts_with(r"\systemroot\") {
        let sys = crate::util::system_root();
        p = format!("{}{}", sys, &p[r"\SystemRoot".len()..]);
    } else if p.starts_with(r"\\") {
        // UNC path: keep.
    } else if p.len() >= 2 && p.as_bytes()[1] == b':' {
        // Drive path (could be C:relative without root).
        if p.len() >= 3 && p.as_bytes()[2] == b'\\' {
        } else if p.len() == 2 {
            return Err("drive-relative path refused".into());
        }
    } else if p.starts_with('\\') {
        return Err(format!("kernel object path refused: {input}"));
    } else {
        // Relative paths are not valid hook paths.
        return Err(format!("relative path refused: {input}"));
    }

    let out = normalize_dos_lexical(&p)?;
    // Expand 8.3 names if the object exists.
    let out = expand_long_name(&out).unwrap_or(out);
    Ok(out)
}

/// Lexical normalization of an absolute DOS path (drive or UNC).
pub fn normalize_dos_lexical(path: &str) -> Result<String, String> {
    let p = path.replace('/', "\\");
    let (root, rest) = if is_unc(&p) {
        // \\server\share\rest
        let parts: Vec<&str> = p.trim_start_matches('\\').split('\\').collect();
        if parts.len() < 2 || parts[0].is_empty() || parts[1].is_empty() {
            return Err(format!("invalid UNC path: {path}"));
        }
        (format!(r"\\{}\{}", parts[0], parts[1]), parts[2..].join("\\"))
    } else if p.len() >= 2 && p.as_bytes()[1] == b':' && p.as_bytes()[0].is_ascii_alphabetic() {
        let drive = (p.as_bytes()[0] as char).to_ascii_uppercase();
        let rest = if p.len() > 2 { &p[2..] } else { "" };
        if !rest.is_empty() && !rest.starts_with('\\') {
            return Err(format!("drive-relative path refused: {path}"));
        }
        (format!("{}:", drive), rest.trim_start_matches('\\').to_string())
    } else {
        return Err(format!("not an absolute DOS path: {path}"));
    };

    let mut stack: Vec<&str> = Vec::new();
    for comp in rest.split('\\') {
        match comp {
            "" | "." => continue,
            ".." => {
                stack.pop();
            }
            c => stack.push(c),
        }
    }
    let mut result = root;
    if stack.is_empty() {
        result.push('\\');
        return Ok(result);
    }
    for c in stack {
        result.push('\\');
        result.push_str(c);
    }
    Ok(strip_data_stream_suffix(result))
}

fn strip_data_stream_suffix(mut p: String) -> String {
    let lower = p.to_ascii_lowercase();
    if lower.ends_with("::$data") {
        let new_len = p.len() - "::$data".len();
        p.truncate(new_len);
        // If we stripped to a trailing separator (path was just the root), put it back.
        if p.ends_with(':') || p.ends_with(r"\") {
            return normalize_root_suffix(p);
        }
    }
    p
}

fn normalize_root_suffix(mut p: String) -> String {
    if p.len() == 2 && p.as_bytes()[1] == b':' {
        p.push('\\');
    }
    p
}

/// Whether a normalized path is the root of a drive, such as `C:\`.
pub fn is_drive_root(path: &str) -> bool {
    matches!(path.as_bytes(), [letter, b':', b'\\'] if letter.is_ascii_alphabetic())
}

pub fn is_unc(path: &str) -> bool {
    path.starts_with(r"\\") && !path.starts_with(r"\\?\")
}

/// Case-folded key used for comparisons and coalescing.
pub fn match_key(path: &str) -> String {
    path.replace('/', "\\").to_ascii_lowercase()
}

/// Convert a normalized DOS path to one suitable for glob matching (forward slashes).
pub fn glob_path(path: &str) -> String {
    path.replace('\\', "/")
}

/// Add the `\\?\` prefix so Win32 APIs accept long paths and do not normalize.
pub fn to_long_path(path: &str) -> String {
    if path.starts_with(r"\\?\") {
        return path.to_string();
    }
    if let Some(rest) = path.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{}", rest)
    } else {
        format!(r"\\?\{}", path)
    }
}

fn expand_long_name(path: &str) -> Option<String> {
    let long = to_long_path(path);
    let w = wide_null(&long);
    let needed = unsafe { GetLongPathNameW(w.as_ptr(), std::ptr::null_mut(), 0) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u16; needed as usize + 1];
    let n = unsafe { GetLongPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if n == 0 || n as usize >= buf.len() {
        return None;
    }
    let s = from_wide_buf(&buf[..n as usize]);
    // GetLongPathNameW may strip the \\?\ prefix; normalize again lexically.
    let s = s
        .strip_prefix(r"\\?\UNC\")
        .map(|r| format!(r"\\{}", r))
        .or_else(|| s.strip_prefix(r"\\?\").map(|r| r.to_string()))
        .unwrap_or(s);
    normalize_dos_lexical(&s).ok()
}

/// Read the final normalized path of an open handle.
pub fn final_path_from_handle(handle: HANDLE) -> Result<String, String> {
    let mut buf = vec![0u16; 512];
    loop {
        let n = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        };
        if n == 0 {
            return Err(format!(
                "GetFinalPathNameByHandleW: {}",
                std::io::Error::last_os_error()
            ));
        }
        if (n as usize) < buf.len() {
            let s = from_wide_buf(&buf[..n as usize]);
            return normalize_dos_lexical(
                s.strip_prefix(r"\\?\UNC\")
                    .map(|r| format!(r"\\{}", r))
                    .unwrap_or_else(|| s.strip_prefix(r"\\?\").unwrap_or(&s).to_string())
                    .as_str(),
            );
        }
        buf.resize(n as usize + 1, 0);
    }
}

/// True if the path exists and is a directory.
pub fn is_directory(path: &str) -> bool {
    let w = wide_null(&to_long_path(path));
    let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
    attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
}

/// Check that no existing component of `path` up to and including the final
/// component is a reparse point. Returns the Win32 error from the first open
/// that fails.
pub fn ensure_no_reparse_components(path: &str) -> Result<(), std::io::Error> {
    ensure_no_reparse_inner(path, true)
}

/// Check every component above `path` (excluding the final component) for
/// reparse points. Used before creating/opening the final object, which is
/// checked separately via FILE_FLAG_OPEN_REPARSE_POINT.
pub fn ensure_no_reparse_parents(path: &str) -> Result<(), std::io::Error> {
    ensure_no_reparse_inner(path, false)
}

fn ensure_no_reparse_inner(path: &str, include_final: bool) -> Result<(), std::io::Error> {
    let path = normalize_dos_lexical(path)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mut comps = components_of(&path);
    if !include_final && comps.len() > 1 {
        comps.pop();
    }
    let mut prefix = String::new();
    for (i, c) in comps.iter().enumerate() {
        if i == 0 {
            prefix = c.clone(); // "C:" or "\\\\server\\share"
        } else {
            prefix.push('\\');
            prefix.push_str(c);
        }
        let open = if i == 0 && c.len() == 2 {
            format!("{}\\", prefix)
        } else {
            prefix.clone()
        };
        let w = wide_null(&to_long_path(&open));
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        let mut info: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            GetFileInformationByHandleEx(
                h,
                windows_sys::Win32::Storage::FileSystem::FileAttributeTagInfo,
                &mut info as *mut _ as *mut _,
                std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        };
        unsafe { CloseHandle(h) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "reparse point in path",
            ));
        }
    }
    Ok(())
}

/// Split a normalized absolute DOS path into [root, component...].
fn components_of(path: &str) -> Vec<String> {
    if is_unc(path) {
        let mut it = path.trim_start_matches('\\').split('\\');
        let server = it.next().unwrap_or("");
        let share = it.next().unwrap_or("");
        let mut v = vec![format!(r"\\{}\{}", server, share)];
        v.extend(it.filter(|s| !s.is_empty()).map(|s| s.to_string()));
        v
    } else {
        let mut v = Vec::new();
        let mut it = path.split('\\');
        if let Some(drive) = it.next() {
            v.push(drive.to_string()); // "C:"
        }
        v.extend(it.filter(|s| !s.is_empty()).map(|s| s.to_string()));
        v
    }
}

/// Expand a glob pattern's static prefix (before the first wildcard) to a path
/// suitable for a standing ACL. Returns None if there is no static directory.
pub fn static_root(pattern: &str) -> Option<String> {
    let p = pattern.replace('/', "\\");
    let cut = p.find(|c| matches!(c, '*' | '?' | '[' | '{')).unwrap_or(p.len());
    let mut prefix = &p[..cut];
    if cut < p.len() {
        // Drop the partial component preceding the wildcard.
        if let Some(pos) = prefix.rfind('\\') {
            prefix = &prefix[..pos];
        } else {
            return None;
        }
    }
    let prefix = prefix.trim_end_matches('\\');
    if prefix.is_empty() || prefix.len() == 2 && prefix.ends_with(':') {
        return Some(format!("{}\\", prefix));
    }
    normalize_dos_lexical(prefix).ok()
}

/// True if a file grant target (exact path or glob) would resolve to a
/// protected root.
pub fn is_protected_grant_target(target: &str) -> bool {
    let root = if target.contains(['*', '?', '[', '{']) {
        static_root(target)
    } else {
        normalize_dos_lexical(target).ok()
    };
    root.and_then(|r| protected_root_name(&r)).is_some()
}

/// Refuse standing grants on drive roots, system root, Program Files roots and
/// the user's profile root.
pub fn protected_root_name(path: &str) -> Option<String> {
    let key = match_key(path.trim_end_matches('\\'));
    if key.len() == 2 && key.as_bytes()[1] == b':' {
        return Some(format!("drive root {}", path));
    }
    let sys = crate::util::system_root();
    if !sys.is_empty() && key == match_key(sys.trim_end_matches('\\')) {
        return Some("%SystemRoot%".into());
    }
    for pf in crate::util::program_files() {
        if !pf.is_empty() && key == match_key(pf.trim_end_matches('\\')) {
            return Some("%ProgramFiles%".into());
        }
    }
    let up = crate::util::user_profile();
    if !up.is_empty() && key == match_key(up.trim_end_matches('\\')) {
        return Some("%USERPROFILE%".into());
    }
    None
}

/// Open the file at `path` without following reparse points for attribute checks.
/// Returns the raw handle.
pub fn open_raw(path: &str, access: u32, share: u32, disposition: u32, flags: u32) -> std::io::Result<HANDLE> {
    let w = wide_null(&to_long_path(path));
    let h = unsafe { CreateFileW(w.as_ptr(), access, share, std::ptr::null(), disposition, flags, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(h)
    }
}

/// Owned raw handle helper.
pub struct OwnedHandle(pub HANDLE);
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}
impl OwnedHandle {
    pub fn from_file(f: File) -> Self {
        let raw = f.as_raw_handle();
        std::mem::forget(f);
        Self(raw as HANDLE)
    }
    pub fn to_file(self) -> File {
        let raw = self.0;
        std::mem::forget(self);
        unsafe { File::from_raw_handle(raw as _) }
    }
    pub fn into_raw(self) -> HANDLE {
        let h = self.0;
        std::mem::forget(self);
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map() -> Vec<(String, String)> {
        vec![(r"\Device\HarddiskVolume3".to_string(), "C:".to_string())]
    }

    #[test]
    fn normalizes_device_and_prefixes() {
        let m = map();
        let a = normalize_with_map(r"\Device\HarddiskVolume3\Users\Maxine\x", &m).unwrap();
        assert_eq!(a, r"C:\Users\Maxine\x");
        let b = normalize_with_map(r"\??\C:\Users\Maxine\x", &m).unwrap();
        assert_eq!(b, r"C:\Users\Maxine\x");
        let c = normalize_with_map(r"\\?\C:\Users\Maxine\..\Maxine\.\x", &m).unwrap();
        assert_eq!(c, r"C:\Users\Maxine\x");
        let d = normalize_with_map(r"c:/users/maxine/x", &m).unwrap();
        assert_eq!(d.to_ascii_lowercase(), r"c:\users\maxine\x");
    }

    #[test]
    fn strips_only_default_data_stream() {
        let m = map();
        let a = normalize_with_map(r"C:\a\b.txt::$DATA", &m).unwrap();
        assert_eq!(a, r"C:\a\b.txt");
        let b = normalize_with_map(r"C:\a\b.txt:secret", &m).unwrap();
        assert_eq!(b, r"C:\a\b.txt:secret");
        let c = normalize_with_map(r"C:\\a\\\b", &m).unwrap();
        assert_eq!(c, r"C:\a\b");
    }

    #[test]
    fn refuses_devices_and_relative() {
        let m = map();
        for bad in [
            r"\Device\NamedPipe\lowbox",
            r"\Device\Afd",
            r"\??\GLOBALROOT\Device\X",
            r"\\?\GLOBALROOT\Device\X",
            r"\Device\HarddiskVolume99\x",
            r"relative\path",
            r"\BaseNamedObjects\x",
            r"C:relative",
        ] {
            assert!(normalize_with_map(bad, &m).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn unc_conversion() {
        let m = map();
        let a = normalize_with_map(r"\??\UNC\server\share\dir\file.txt", &m).unwrap();
        assert_eq!(a, r"\\server\share\dir\file.txt");
        let b = normalize_with_map(r"\\?\UNC\server\share\dir\file.txt", &m).unwrap();
        assert_eq!(b, r"\\server\share\dir\file.txt");
        assert!(is_unc(&b));
        assert_eq!(to_long_path(&b), r"\\?\UNC\server\share\dir\file.txt");
    }

    #[test]
    fn drive_roots() {
        assert!(is_drive_root(&normalize_nt_path(r"\??\W:\").unwrap()));
        for path in [r"C:\Windows", r"\\server\share\", r"\\?\C:\", ""] {
            assert!(!is_drive_root(path), "{path}");
        }
    }

    #[test]
    fn static_roots() {
        assert_eq!(static_root(r"C:\ws\**").as_deref(), Some(r"C:\ws"));
        assert_eq!(static_root(r"C:\ws\src\**\*.rs").as_deref(), Some(r"C:\ws\src"));
        assert_eq!(static_root(r"**\.env"), None);
        assert_eq!(static_root(r"C:\a\b.txt").as_deref(), Some(r"C:\a\b.txt"));
    }

    #[test]
    fn protected_roots() {
        let up = crate::util::user_profile();
        if !up.is_empty() {
            assert!(protected_root_name(&up).is_some());
            assert!(protected_root_name(&format!(r"{}\proj", up)).is_none());
        }
        assert!(protected_root_name(r"C:\").is_some());
        assert!(protected_root_name(r"C:").is_some());
    }

    #[test]
    fn resolves_dotdot_allowed() {
        let m = map();
        let a = normalize_with_map(r"C:\a\..\..\b", &m).unwrap();
        assert_eq!(a, r"C:\b");
        let b = normalize_with_map(r"C:\a\b\..", &m).unwrap();
        assert_eq!(b, r"C:\a");
        let c = normalize_with_map(r"C:\", &m).unwrap();
        assert_eq!(c, r"C:\");
    }
}

#[cfg(test)]
mod registry_tests {
    use super::*;

    #[test]
    fn normalizes_registry_paths() {
        let sid = "S-1-5-21-1-2-3-1000";
        assert_eq!(
            normalize_registry_path(r"\REGISTRY\MACHINE\SOFTWARE\Foo\", sid).unwrap(),
            r"HKLM\SOFTWARE\Foo"
        );
        assert_eq!(
            normalize_registry_path(
                r"\REGISTRY\USER\S-1-5-21-1-2-3-1000\Software\Bar",
                sid
            )
            .unwrap(),
            r"HKCU\Software\Bar"
        );
        assert_eq!(
            normalize_registry_path(r"\REGISTRY\USER\S-1-5-21-9-9-9-1001\X", sid).unwrap(),
            r"HKU\S-1-5-21-9-9-9-1001\X"
        );
        assert!(normalize_registry_path(r"\REGISTRY\A\Foo", sid).is_err());
        assert!(normalize_registry_path(r"\REGISTRY\MACHINE\SOFTWARE\A/B", sid).is_err());
        assert!(registry_grant_is_protected("HKLM"));
        assert!(registry_grant_is_protected("HKLM/**"));
        assert!(registry_grant_is_protected("HKU/S-1-5-21-1-2-3-1000/**"));
        assert!(!registry_grant_is_protected("HKLM/SOFTWARE/**"));
        assert!(!registry_grant_is_protected(r"HKCU\Software\Foo\**"));
    }
}
