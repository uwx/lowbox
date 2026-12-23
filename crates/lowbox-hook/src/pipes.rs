//! Named pipes inside an AppContainer.
//!
//! An AppContainer may only create pipes below `\\.\pipe\LOCAL\`. Programs that
//! pick other names, such as Node creating a child's stdio, fail or retry for
//! ever. A refused name is created below `LOCAL\` instead, and later opens of
//! that name by the same process are sent there too.

use std::ffi::{c_void, CStr};
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_ACCESS_DENIED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::GetCurrentThread;

/// Redirected names remembered for later opens; the oldest is forgotten.
const REMEMBERED: usize = 256;

static CREATE_PIPE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static CREATE_FILE_W: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static CREATE_FILE_A: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
/// Lower-cased pipe names (after `pipe\`) that now live below `LOCAL\`.
static REDIRECTED: Mutex<Vec<Vec<u16>>> = Mutex::new(Vec::new());

type CreateNamedPipe = unsafe extern "system" fn(
    *const u16,
    u32,
    u32,
    u32,
    u32,
    u32,
    u32,
    *const SECURITY_ATTRIBUTES,
) -> HANDLE;
type CreateFile<C> = unsafe extern "system" fn(
    *const C,
    u32,
    u32,
    *const SECURITY_ATTRIBUTES,
    u32,
    u32,
    HANDLE,
) -> HANDLE;

fn lower(unit: u16) -> u16 {
    if (b'A' as u16..=b'Z' as u16).contains(&unit) {
        unit + 32
    } else {
        unit
    }
}

/// Splits `\\.\pipe\name` or `\\?\pipe\name` into the lower-cased `name`,
/// unless it is already below `LOCAL\`.
fn pipe_name(path: impl Iterator<Item = u16>) -> Option<Vec<u16>> {
    let path: Vec<u16> = path.map(lower).collect();
    let is = |unit: u16, text: &[u8]| text.iter().any(|&b| unit == b as u16);
    let prefix = path.len() > 9
        && is(path[0], b"\\/")
        && is(path[1], b"\\/")
        && is(path[2], b".?")
        && is(path[3], b"\\/")
        && path[4..8].iter().copied().eq("pipe".encode_utf16())
        && is(path[8], b"\\/");
    let name = path.get(9..).filter(|_| prefix)?;
    (!name.iter().copied().take(6).eq("local\\".encode_utf16())).then(|| name.to_vec())
}

fn local_path(name: &[u16]) -> Vec<u16> {
    r"\\.\pipe\LOCAL\"
        .encode_utf16()
        .chain(name.iter().copied())
        .chain(Some(0))
        .collect()
}

unsafe fn wide_units<'a>(text: *const u16) -> impl Iterator<Item = u16> + 'a {
    (0..).map(move |i| *text.add(i)).take_while(|&u| u != 0)
}

/// The `LOCAL\` path to open instead of `name`, if this process redirected it.
fn redirected(name: Option<Vec<u16>>) -> Option<Vec<u16>> {
    let name = name?;
    let known = REDIRECTED.lock().unwrap_or_else(|e| e.into_inner());
    known.contains(&name).then(|| local_path(&name))
}

unsafe extern "system" fn create_named_pipe(
    path: *const u16,
    open_mode: u32,
    pipe_mode: u32,
    instances: u32,
    out_buffer: u32,
    in_buffer: u32,
    timeout: u32,
    security: *const SECURITY_ATTRIBUTES,
) -> HANDLE {
    let next: CreateNamedPipe = std::mem::transmute(CREATE_PIPE.load(Ordering::SeqCst));
    let create = |path: *const u16| {
        next(path, open_mode, pipe_mode, instances, out_buffer, in_buffer, timeout, security)
    };
    let handle = create(path);
    if handle != INVALID_HANDLE_VALUE || GetLastError() != ERROR_ACCESS_DENIED || path.is_null() {
        return handle;
    }
    let Some(name) = pipe_name(wide_units(path)) else {
        return handle;
    };
    let handle = create(local_path(&name).as_ptr());
    if handle != INVALID_HANDLE_VALUE {
        let mut known = REDIRECTED.lock().unwrap_or_else(|e| e.into_inner());
        if !known.contains(&name) {
            if known.len() == REMEMBERED {
                known.remove(0);
            }
            known.push(name);
        }
    }
    handle
}

unsafe extern "system" fn create_file_w(
    path: *const u16,
    access: u32,
    share: u32,
    security: *const SECURITY_ATTRIBUTES,
    disposition: u32,
    flags: u32,
    template: HANDLE,
) -> HANDLE {
    let next: CreateFile<u16> = std::mem::transmute(CREATE_FILE_W.load(Ordering::SeqCst));
    let local = (!path.is_null() && *path == b'\\' as u16)
        .then(|| redirected(pipe_name(wide_units(path))))
        .flatten();
    let path = local.as_ref().map_or(path, |p| p.as_ptr());
    next(path, access, share, security, disposition, flags, template)
}

unsafe extern "system" fn create_file_a(
    path: *const u8,
    access: u32,
    share: u32,
    security: *const SECURITY_ATTRIBUTES,
    disposition: u32,
    flags: u32,
    template: HANDLE,
) -> HANDLE {
    if !path.is_null() && *path == b'\\' {
        // Pipe names are ASCII in practice; a lossy widening cannot match a wrong one.
        let bytes = CStr::from_ptr(path.cast()).to_bytes();
        if let Some(local) = redirected(pipe_name(bytes.iter().map(|&b| b as u16))) {
            let next: CreateFile<u16> = std::mem::transmute(CREATE_FILE_W.load(Ordering::SeqCst));
            return next(local.as_ptr(), access, share, security, disposition, flags, template);
        }
    }
    let next: CreateFile<u8> = std::mem::transmute(CREATE_FILE_A.load(Ordering::SeqCst));
    next(path, access, share, security, disposition, flags, template)
}

pub unsafe fn install() {
    let name: Vec<u16> = "kernelbase.dll".encode_utf16().chain(Some(0)).collect();
    let module = GetModuleHandleW(name.as_ptr());
    if module.is_null() {
        return;
    }
    let hooks: [(&AtomicPtr<c_void>, &[u8], *const c_void); 3] = [
        (&CREATE_PIPE, b"CreateNamedPipeW\0", create_named_pipe as *const c_void),
        (&CREATE_FILE_W, b"CreateFileW\0", create_file_w as *const c_void),
        (&CREATE_FILE_A, b"CreateFileA\0", create_file_a as *const c_void),
    ];
    if detours_sys::DetourTransactionBegin() != 0 {
        return;
    }
    detours_sys::DetourUpdateThread(GetCurrentThread() as *mut _);
    for (original, symbol, replacement) in hooks {
        if let Some(target) = GetProcAddress(module, symbol.as_ptr()) {
            original.store(target as *const c_void as *mut c_void, Ordering::SeqCst);
            detours_sys::DetourAttach(original.as_ptr().cast(), replacement as *mut _);
        }
    }
    detours_sys::DetourTransactionCommit();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pipes_outside_local_are_named() {
        let name = |path: &str| pipe_name(path.encode_utf16()).map(|n| String::from_utf16_lossy(&n));
        assert_eq!(name(r"\\.\pipe\uv\A-1").as_deref(), Some(r"uv\a-1"));
        assert_eq!(name(r"\\?\PIPE\x").as_deref(), Some("x"));
        assert_eq!(name(r"\\.\pipe\LOCAL\x"), None);
        assert_eq!(name(r"\\.\pipe\"), None);
        assert_eq!(name(r"\\server\pipe\x"), None);
        assert_eq!(name(r"C:\pipe\x"), None);
    }
}
