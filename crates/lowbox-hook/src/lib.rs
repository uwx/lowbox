//! lowbox_hook.dll: injected into sandboxed processes. Hooks NtCreateFile and
//! NtOpenFile, forwarding ACCESS_DENIED opens to the broker and returning a
//! duplicated handle (or retrying after an ACL grant).
//!
//! Design constraints: runs inside hostile sandboxed processes; bypassing the
//! hook can only lose access. No threads, minimal allocation, panic = abort.

use std::cell::{Cell, RefCell};
use std::ffi::{c_void, CString};
use std::ptr::{null_mut, null};
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use std::sync::OnceLock;

use lowbox_proto::hook::{self, Header, Reply, RequestMeta};

mod capture;
mod lookup;
mod pipes;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileAttributesW, GetFinalPathNameByHandleW, ReadFile, WriteFile,
    FILE_NAME_NORMALIZED, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleW, GetProcAddress,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetCurrentThread, GetProcessId, OpenProcess,
};

const STATUS_SUCCESS: i32 = 0;
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const READ_CONTROL: u32 = 0x0002_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_OPEN: u32 = 1;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: HANDLE,
    object_name: *mut UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[repr(C)]
union IoStatusBlockUnion {
    status: i32,
    pointer: *mut c_void,
}

#[repr(C)]
struct IoStatusBlock {
    anonymous: IoStatusBlockUnion,
    information: usize,
}

type NtCreateFileFn = unsafe extern "system" fn(
    *mut HANDLE,
    u32,
    *mut ObjectAttributes,
    *mut IoStatusBlock,
    *mut i64,
    u32,
    u32,
    u32,
    u32,
    *mut c_void,
    u32,
) -> i32;

type NtOpenFileFn = unsafe extern "system" fn(
    *mut HANDLE,
    u32,
    *mut ObjectAttributes,
    *mut IoStatusBlock,
    u32,
    u32,
) -> i32;

type NtQueryAttributesFn = unsafe extern "system" fn(*mut ObjectAttributes, *mut c_void) -> i32;

extern "system" {
    fn NtQueryInformationFile(
        file: HANDLE,
        status: *mut IoStatusBlock,
        information: *mut c_void,
        length: u32,
        class: u32,
    ) -> i32;
}

type NtCreateKeyFn = unsafe extern "system" fn(
    *mut HANDLE,
    u32,
    *mut ObjectAttributes,
    u32,
    *mut UnicodeString,
    u32,
    *mut u32,
) -> i32;

type NtOpenKeyFn =
    unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes) -> i32;

type NtOpenKeyExFn =
    unsafe extern "system" fn(*mut HANDLE, u32, *mut ObjectAttributes, u32) -> i32;

type NtQueryKeyFn =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;

static ORIG_NT_CREATE_FILE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_NT_OPEN_FILE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_NT_QUERY_ATTRIBUTES: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_NT_QUERY_FULL_ATTRIBUTES: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_NT_CREATE_USER_PROCESS: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_NT_CREATE_KEY: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_NT_OPEN_KEY: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static ORIG_NT_OPEN_KEY_EX: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static NT_QUERY_KEY: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static DLL_PATH: OnceLock<CString> = OnceLock::new();
static STARTUP: OnceLock<hook::StartupBlock> = OnceLock::new();
static PIPE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static NEXT_REQUEST: AtomicU64 = AtomicU64::new(1);
static PIPE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static DLL_HINSTANCE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static DENY_PATTERNS: OnceLock<Vec<String>> = OnceLock::new();
static REG_DENY_PATTERNS: OnceLock<Vec<String>> = OnceLock::new();
static FORCE_ROOTS: OnceLock<Vec<String>> = OnceLock::new();
static USER_SID: OnceLock<String> = OnceLock::new();

thread_local! {
    static IN_HOOK: Cell<bool> = const { Cell::new(false) };
    static FRAME: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Runs `f` with this thread's frame buffer. Files and keys are still opened
/// while a thread is being torn down, after the buffer is gone.
fn with_frame<R>(f: impl Fn(&RefCell<Vec<u8>>) -> R) -> R {
    match FRAME.try_with(&f) {
        Ok(result) => result,
        Err(_) => f(&RefCell::new(Vec::new())),
    }
}

struct HookGuard;

impl Drop for HookGuard {
    fn drop(&mut self) {
        IN_HOOK.with(|f| f.set(false));
    }
}

fn enter_hook() -> Option<HookGuard> {
    IN_HOOK.with(|f| {
        if f.get() {
            None
        } else {
            f.set(true);
            Some(HookGuard)
        }
    })
}

#[no_mangle]
pub extern "system" fn DllMain(
    hinst: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == 1 {
        // PROCESS_ATTACH
        DLL_HINSTANCE.store(hinst, Ordering::SeqCst);
        unsafe {
            init();
        }
    }
    1
}

unsafe fn init() {
    let startup = read_startup_block();
    let startup = match startup.or_else(|| {
        std::env::var("LOWBOX_HOOK_PIPE").ok().map(|p| hook::StartupBlock {
            sandbox_id: String::new(),
            pipe_name: p,
            user_sid: String::new(),
            deny_patterns: Vec::new(),
            registry_deny_patterns: Vec::new(),
            enforce_roots: Vec::new(),
            capture_frames: false,
        })
    }) {
        Some(s) => s,
        None => return,
    };
    let _ = STARTUP.set(startup.clone());
    let pipe_name = startup.pipe_name.clone();
    if !startup.deny_patterns.is_empty() {
        let _ = DENY_PATTERNS.set(startup.deny_patterns.clone());
    }
    if !startup.registry_deny_patterns.is_empty() {
        let _ = REG_DENY_PATTERNS.set(startup.registry_deny_patterns.clone());
    }
    if !startup.enforce_roots.is_empty() {
        let _ = FORCE_ROOTS.set(startup.enforce_roots.clone());
    }
    if !startup.user_sid.is_empty() {
        let _ = USER_SID.set(startup.user_sid.clone());
    }
    // Resolve our own DLL path for child injection.
    let hinst = DLL_HINSTANCE.load(Ordering::SeqCst);
    if !hinst.is_null() {
        let mut buf = [0u16; 1024];
        let n = GetModuleFileNameW(hinst, buf.as_mut_ptr(), buf.len() as u32);
        if n > 0 {
            let path = String::from_utf16_lossy(&buf[..n as usize]);
            if let Ok(c) = CString::new(path) {
                let _ = DLL_PATH.set(c);
            }
        }
    }
    let wpipe: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    let h = CreateFileW(
        wpipe.as_ptr(),
        GENERIC_READ | GENERIC_WRITE,
        0,
        null(),
        OPEN_EXISTING,
        0,
        null_mut(),
    );
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return;
    }
    PIPE.store(h, Ordering::SeqCst);
    pipes::install();
    if startup.capture_frames {
        capture::install();
    }

    let ntdll_w: Vec<u16> = "ntdll.dll".encode_utf16().chain(std::iter::once(0)).collect();
    let ntdll = GetModuleHandleW(ntdll_w.as_ptr());
    if ntdll.is_null() {
        return;
    }
    let create_ptr = GetProcAddress(ntdll, b"NtCreateFile\0".as_ptr());
    let open_ptr = GetProcAddress(ntdll, b"NtOpenFile\0".as_ptr());
    let create_user_ptr = GetProcAddress(ntdll, b"NtCreateUserProcess\0".as_ptr());
    let create_key_ptr = GetProcAddress(ntdll, b"NtCreateKey\0".as_ptr());
    let open_key_ptr = GetProcAddress(ntdll, b"NtOpenKey\0".as_ptr());
    let open_key_ex_ptr = GetProcAddress(ntdll, b"NtOpenKeyEx\0".as_ptr());
    let query_key_ptr = GetProcAddress(ntdll, b"NtQueryKey\0".as_ptr());
    if let Some(p) = query_key_ptr {
        NT_QUERY_KEY.store(p as *const () as *mut c_void, Ordering::SeqCst);
    }
    if let Some(p) = create_key_ptr {
        ORIG_NT_CREATE_KEY.store(p as *const () as *mut c_void, Ordering::SeqCst);
    }
    if let Some(p) = open_key_ptr {
        ORIG_NT_OPEN_KEY.store(p as *const () as *mut c_void, Ordering::SeqCst);
    }
    if let Some(p) = open_key_ex_ptr {
        ORIG_NT_OPEN_KEY_EX.store(p as *const () as *mut c_void, Ordering::SeqCst);
    }
    if create_ptr.is_none() || open_ptr.is_none() {
        return;
    }
    if let Some(p) = create_user_ptr {
        ORIG_NT_CREATE_USER_PROCESS
            .store(p as *const () as *mut c_void, Ordering::SeqCst);
    }
    let create_fn = std::mem::transmute::<*const c_void, NtCreateFileFn>(
        create_ptr.unwrap() as *const () as *const c_void,
    );
    let open_fn = std::mem::transmute::<*const c_void, NtOpenFileFn>(
        open_ptr.unwrap() as *const () as *const c_void,
    );
    ORIG_NT_CREATE_FILE.store(create_fn as *mut c_void, Ordering::SeqCst);
    ORIG_NT_OPEN_FILE.store(open_fn as *mut c_void, Ordering::SeqCst);

    if detours_sys::DetourTransactionBegin() != 0 {
        return;
    }
    detours_sys::DetourUpdateThread(GetCurrentThread());
    let hook_create: *mut c_void = hook_nt_create_file as *const () as *mut c_void;
    let hook_open: *mut c_void = hook_nt_open_file as *const () as *mut c_void;
    detours_sys::DetourAttach(ORIG_NT_CREATE_FILE.as_ptr(), hook_create);
    detours_sys::DetourAttach(ORIG_NT_OPEN_FILE.as_ptr(), hook_open);
    lookup::attach(ntdll);
    for (original, symbol, hook) in [
        (
            &ORIG_NT_QUERY_ATTRIBUTES,
            b"NtQueryAttributesFile\0".as_slice(),
            hook_nt_query_attributes as *const () as *mut c_void,
        ),
        (
            &ORIG_NT_QUERY_FULL_ATTRIBUTES,
            b"NtQueryFullAttributesFile\0".as_slice(),
            hook_nt_query_full_attributes as *const () as *mut c_void,
        ),
    ] {
        if let Some(target) = GetProcAddress(ntdll, symbol.as_ptr()) {
            original.store(target as *const () as *mut c_void, Ordering::SeqCst);
            detours_sys::DetourAttach(original.as_ptr(), hook);
        }
    }
    if !ORIG_NT_CREATE_USER_PROCESS.load(Ordering::SeqCst).is_null() {
        let hook_child: *mut c_void = hook_nt_create_user_process as *const () as *mut c_void;
        detours_sys::DetourAttach(ORIG_NT_CREATE_USER_PROCESS.as_ptr(), hook_child);
    }
    if !ORIG_NT_CREATE_KEY.load(Ordering::SeqCst).is_null() {
        let h: *mut c_void = hook_nt_create_key as *const () as *mut c_void;
        detours_sys::DetourAttach(ORIG_NT_CREATE_KEY.as_ptr(), h);
    }
    if !ORIG_NT_OPEN_KEY.load(Ordering::SeqCst).is_null() {
        let h: *mut c_void = hook_nt_open_key as *const () as *mut c_void;
        detours_sys::DetourAttach(ORIG_NT_OPEN_KEY.as_ptr(), h);
    }
    if !ORIG_NT_OPEN_KEY_EX.load(Ordering::SeqCst).is_null() {
        let h: *mut c_void = hook_nt_open_key_ex as *const () as *mut c_void;
        detours_sys::DetourAttach(ORIG_NT_OPEN_KEY_EX.as_ptr(), h);
    }
    detours_sys::DetourTransactionCommit();
}

unsafe fn read_startup_block() -> Option<hook::StartupBlock> {
    let g = hook::PAYLOAD_GUID;
    let guid = detours_sys::_GUID {
        Data1: g.0,
        Data2: g.1,
        Data3: g.2,
        Data4: g.3,
    };
    // Detours copies payloads into a standalone mini-PE image in memory, so
    // search every mapped PE image, not just the main module.
    let mut prev: detours_sys::HMODULE = null_mut();
    loop {
        let m = detours_sys::DetourEnumerateModules(prev);
        if m.is_null() {
            break;
        }
        let mut size: u32 = 0;
        let p = detours_sys::DetourFindPayload(m, &guid, &mut size);
        prev = m;
        if p.is_null() || size < 2 {
            continue;
        }
        let units = std::slice::from_raw_parts(p as *const u16, (size as usize) / 2);
        if let Some(found) = hook::decode_startup_block(units) {
            return Some(found);
        }
    }
    None
}

unsafe extern "system" fn hook_nt_create_file(
    file_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    io_status_block: *mut IoStatusBlock,
    allocation_size: *mut i64,
    file_attributes: u32,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    ea_buffer: *mut c_void,
    ea_length: u32,
) -> i32 {
    let orig = std::mem::transmute::<*const c_void, NtCreateFileFn>(
        ORIG_NT_CREATE_FILE.load(Ordering::SeqCst) as *const c_void,
    );
    let mut forced = force_root_matches(object_attributes);
    if forced && create_disposition == FILE_OPEN && !force_path_exists(object_attributes) {
        // A read/open of a nonexistent path under a bind mount should surface
        // as NOT_FOUND, not an approval prompt. cmd.exe probes command strings
        // this way while parsing `/c "..."`.
        forced = false;
    }
    if forced {
        match escalate(
            desired_access,
            object_attributes,
            share_access,
            create_disposition,
            create_options,
        ) {
            Escalation::Handle(h) => {
                *file_handle = h as HANDLE;
                if !io_status_block.is_null() {
                    (*io_status_block).anonymous.status = STATUS_SUCCESS;
                    (*io_status_block).information = if create_disposition == 2 { 2 } else { 1 };
                }
                return STATUS_SUCCESS;
            }
            Escalation::Deny(st) => return st,
            Escalation::Retry => {}
        }
    } else if let Some(denied) = deny_precheck(
        desired_access,
        object_attributes,
        share_access,
        create_disposition,
        create_options,
    ) {
        return denied;
    }
    let status = orig(
        file_handle,
        desired_access,
        object_attributes,
        io_status_block,
        allocation_size,
        file_attributes,
        share_access,
        create_disposition,
        create_options,
        ea_buffer,
        ea_length,
    );
    if status != STATUS_ACCESS_DENIED
        || forced
        || object_attributes.is_null()
        || file_handle.is_null()
    {
        return status;
    }
    match escalate(
        desired_access,
        object_attributes,
        share_access,
        create_disposition,
        create_options,
    ) {
        Escalation::Handle(h) => {
            *file_handle = h as HANDLE;
            if !io_status_block.is_null() {
                (*io_status_block).anonymous.status = STATUS_SUCCESS;
                (*io_status_block).information = if create_disposition == 2 { 2 } else { 1 };
            }
            STATUS_SUCCESS
        }
        Escalation::Retry => orig(
            file_handle,
            desired_access,
            object_attributes,
            io_status_block,
            allocation_size,
            file_attributes,
            share_access,
            create_disposition,
            create_options,
            ea_buffer,
            ea_length,
        ),
        Escalation::Deny(st) => st,
    }
}

unsafe extern "system" fn hook_nt_open_file(
    file_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    io_status_block: *mut IoStatusBlock,
    share_access: u32,
    open_options: u32,
) -> i32 {
    let orig = std::mem::transmute::<*const c_void, NtOpenFileFn>(
        ORIG_NT_OPEN_FILE.load(Ordering::SeqCst) as *const c_void,
    );
    let mut forced = force_root_matches(object_attributes);
    if forced && !force_path_exists(object_attributes) {
        forced = false;
    }
    if forced {
        match escalate(
            desired_access,
            object_attributes,
            share_access,
            FILE_OPEN,
            open_options,
        ) {
            Escalation::Handle(h) => {
                *file_handle = h as HANDLE;
                if !io_status_block.is_null() {
                    (*io_status_block).anonymous.status = STATUS_SUCCESS;
                    (*io_status_block).information = 1;
                }
                return STATUS_SUCCESS;
            }
            Escalation::Deny(st) => return st,
            Escalation::Retry => {}
        }
    } else if let Some(denied) = deny_precheck(
        desired_access,
        object_attributes,
        share_access,
        FILE_OPEN,
        open_options,
    ) {
        return denied;
    }
    let status = orig(
        file_handle,
        desired_access,
        object_attributes,
        io_status_block,
        share_access,
        open_options,
    );
    if status != STATUS_ACCESS_DENIED
        || forced
        || object_attributes.is_null()
        || file_handle.is_null()
    {
        return status;
    }
    match escalate(
        desired_access,
        object_attributes,
        share_access,
        FILE_OPEN,
        open_options,
    ) {
        Escalation::Handle(h) => {
            *file_handle = h as HANDLE;
            if !io_status_block.is_null() {
                (*io_status_block).anonymous.status = STATUS_SUCCESS;
                (*io_status_block).information = 1;
            }
            STATUS_SUCCESS
        }
        Escalation::Retry => orig(
            file_handle,
            desired_access,
            object_attributes,
            io_status_block,
            share_access,
            open_options,
        ),
        Escalation::Deny(st) => st,
    }
}

/// `GetFileAttributes`, and through it most `stat` calls, asks by name without
/// opening the file. When that is refused, the broker is asked for a handle that
/// only reads attributes, as for any other probe.
unsafe fn query_attributes(
    original: &AtomicPtr<c_void>,
    class: u32,
    length: u32,
    object_attributes: *mut ObjectAttributes,
    information: *mut c_void,
) -> i32 {
    let orig = std::mem::transmute::<*const c_void, NtQueryAttributesFn>(
        original.load(Ordering::SeqCst) as *const c_void,
    );
    let status = orig(object_attributes, information);
    if status != STATUS_ACCESS_DENIED || object_attributes.is_null() || information.is_null() {
        return status;
    }
    const SHARE_ALL: u32 = 7;
    match escalate(FILE_READ_ATTRIBUTES | SYNCHRONIZE, object_attributes, SHARE_ALL, FILE_OPEN, 0) {
        Escalation::Handle(h) => {
            let mut io = IoStatusBlock {
                anonymous: IoStatusBlockUnion { pointer: null_mut() },
                information: 0,
            };
            let status = NtQueryInformationFile(h as HANDLE, &mut io, information, length, class);
            CloseHandle(h as HANDLE);
            status
        }
        Escalation::Retry => orig(object_attributes, information),
        Escalation::Deny(status) => status,
    }
}

unsafe extern "system" fn hook_nt_query_attributes(
    object_attributes: *mut ObjectAttributes,
    information: *mut c_void,
) -> i32 {
    // FileBasicInformation, FILE_BASIC_INFORMATION
    query_attributes(&ORIG_NT_QUERY_ATTRIBUTES, 4, 40, object_attributes, information)
}

unsafe extern "system" fn hook_nt_query_full_attributes(
    object_attributes: *mut ObjectAttributes,
    information: *mut c_void,
) -> i32 {
    // FileNetworkOpenInformation, FILE_NETWORK_OPEN_INFORMATION
    query_attributes(&ORIG_NT_QUERY_FULL_ATTRIBUTES, 34, 56, object_attributes, information)
}

enum Escalation {
    Handle(u64),
    Retry,
    Deny(i32),
}

/// Resolve a registry ObjectAttributes path into UTF-16. For relative names
/// under a RootDirectory handle, query the base key path via NtQueryKey.
unsafe fn resolve_registry_path(oa: *mut ObjectAttributes) -> Option<Vec<u16>> {
    let oa = &*oa;
    let us = oa.object_name;
    if us.is_null() {
        return None;
    }
    let us = &*us;
    if us.buffer.is_null() || us.length == 0 {
        return None;
    }
    let name = std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize);
    if oa.root_directory.is_null() || oa.root_directory == INVALID_HANDLE_VALUE {
        return Some(name.to_vec());
    }
    if name[0] == b'\\' as u16 {
        return Some(name.to_vec());
    }
    // Predefined root keys are pseudo-handles that NtQueryKey may reject;
    // map them directly.
    let root_val = oa.root_directory as isize as i32;
    let predefined: Option<Vec<u16>> = match root_val {
        -2147483646 => Some(r"\REGISTRY\MACHINE".encode_utf16().collect()),
        -2147483647 => USER_SID.get().map(|sid| {
            format!(r"\REGISTRY\USER\{sid}").encode_utf16().collect()
        }),
        -2147483645 => Some(r"\REGISTRY\USER".encode_utf16().collect()),
        -2147483648 => Some(
            r"\REGISTRY\MACHINE\SOFTWARE\Classes"
                .encode_utf16()
                .collect(),
        ),
        -2147483643 => Some(
            r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Hardware Profiles\Current"
                .encode_utf16()
                .collect(),
        ),
        _ => None,
    };
    if let Some(base) = predefined {
        let mut out = base;
        if !out.ends_with(&[b'\\' as u16]) {
            out.push(b'\\' as u16);
        }
        out.extend_from_slice(name);
        return Some(out);
    }
    let query_ptr = NT_QUERY_KEY.load(Ordering::SeqCst);
    if query_ptr.is_null() {
        return None;
    }
    let query_key: NtQueryKeyFn = std::mem::transmute(query_ptr as *const c_void);
    // KEY_NAME_INFORMATION: ULONG NameLength; WCHAR Name[].
    let mut buf = [0u16; 1024];
    let mut result_len = 0u32;
    let st = query_key(
        oa.root_directory,
        3, // KeyNameInformation
        buf.as_mut_ptr() as *mut c_void,
        (buf.len() * 2) as u32,
        &mut result_len,
    );
    if st < 0 {
        return None;
    }
    let nbytes = std::ptr::read_unaligned(buf.as_ptr() as *const u32) as usize;
    let units = nbytes / 2;
    if units == 0 || units > buf.len().saturating_sub(2) {
        return None;
    }
    let base = &buf[2..2 + units];
    let mut out: Vec<u16> = Vec::with_capacity(base.len() + 1 + name.len());
    out.extend_from_slice(base);
    if !out.ends_with(&[b'\\' as u16]) {
        out.push(b'\\' as u16);
    }
    out.extend_from_slice(name);
    Some(out)
}

/// Map a native registry path to `HKLM\\...` / `HKCU\\...` / `HKU\\<sid>\\...`
/// for the deny pre-check (matches the broker's canonical form).
unsafe fn canonical_registry_path(nt: &[u16]) -> Option<String> {
    let s = String::from_utf16_lossy(nt);
    let trimmed = s.trim_start_matches('\\');
    let lower = trimmed.to_ascii_lowercase();
    const MACHINE: &str = "registry\\machine";
    if lower == MACHINE || lower.starts_with("registry\\machine\\") {
        return Some(format!("HKLM{}", &trimmed[MACHINE.len()..]));
    }
    const USER: &str = "registry\\user\\";
    if lower.starts_with(USER) {
        let after = &trimmed[USER.len()..];
        let (sid, tail) = match after.split_once('\\') {
            Some((sid, rest)) => (sid, format!("\\{rest}")),
            None => (after, String::new()),
        };
        if sid.is_empty() {
            return None;
        }
        let current = USER_SID.get().map(|s| s.as_str()).unwrap_or("");
        if sid.eq_ignore_ascii_case(current) {
            return Some(format!("HKCU{tail}"));
        }
        return Some(format!("HKU\\{sid}{tail}"));
    }
    None
}

unsafe fn registry_deny_precheck(
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    disposition: u32,
    options: u32,
) -> Option<i32> {
    let patterns = REG_DENY_PATTERNS.get()?;
    if patterns.is_empty() {
        return None;
    }
    let _guard = enter_hook()?;
    let path = resolve_registry_path(object_attributes)?;
    let canonical = canonical_registry_path(&path)?;
    if !deny_matches(patterns, &canonical) {
        return None;
    }
    let pipe = PIPE.load(Ordering::SeqCst);
    if pipe.is_null() {
        return Some(STATUS_ACCESS_DENIED);
    }
    let request_id = NEXT_REQUEST.fetch_add(1, Ordering::SeqCst);
    let meta = RequestMeta {
        pid: GetCurrentProcessId(),
        desired_access,
        share_access: 0,
        disposition,
        options,
        flags: hook::FLAG_REGISTRY,
    };
    let reply = with_frame(|frame_cell| {
        let mut frame = frame_cell.borrow_mut();
        let need = hook::HEADER_LEN + 28 + path.len() * 2;
        if frame.len() < need {
            frame.resize(need, 0);
        }
        let n = hook::encode_request(request_id, &meta, &path, &mut frame)?;
        let _lock = PIPE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if write_all(pipe, &frame[..n]) {
            read_reply(pipe, request_id)
        } else {
            None
        }
    });
    match reply {
        Some(Reply::Handle(_)) => Some(STATUS_ACCESS_DENIED),
        Some(Reply::Deny(st)) => Some(if st == 0 { STATUS_ACCESS_DENIED } else { st }),
        _ => Some(STATUS_ACCESS_DENIED),
    }
}

unsafe fn escalate_registry(
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    disposition: u32,
    options: u32,
) -> Escalation {
    let _guard = match enter_hook() {
        Some(g) => g,
        None => return Escalation::Deny(STATUS_ACCESS_DENIED),
    };
    let pipe = PIPE.load(Ordering::SeqCst);
    if pipe.is_null() {
        return Escalation::Deny(STATUS_ACCESS_DENIED);
    }
    let Some(path) = resolve_registry_path(object_attributes) else {
        return Escalation::Deny(STATUS_ACCESS_DENIED);
    };
    let request_id = NEXT_REQUEST.fetch_add(1, Ordering::SeqCst);
    let meta = RequestMeta {
        pid: GetCurrentProcessId(),
        desired_access,
        share_access: 0,
        disposition,
        options,
        flags: hook::FLAG_REGISTRY,
    };
    let reply = with_frame(|frame_cell| {
        let mut frame = frame_cell.borrow_mut();
        let need = hook::HEADER_LEN + 28 + path.len() * 2;
        if frame.len() < need {
            frame.resize(need, 0);
        }
        let Some(n) = hook::encode_request(request_id, &meta, &path, &mut frame) else {
            return None;
        };
        let _lock = PIPE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if write_all(pipe, &frame[..n]) {
            read_reply(pipe, request_id)
        } else {
            None
        }
    });
    match reply {
        Some(Reply::Handle(h)) => Escalation::Handle(h),
        Some(Reply::Retry) => Escalation::Retry,
        Some(Reply::Deny(st)) => Escalation::Deny(if st == 0 { STATUS_ACCESS_DENIED } else { st }),
        _ => Escalation::Deny(STATUS_ACCESS_DENIED),
    }
}

unsafe extern "system" fn hook_nt_create_key(
    key_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    title_index: u32,
    class: *mut UnicodeString,
    create_options: u32,
    disposition: *mut u32,
) -> i32 {
    let orig = std::mem::transmute::<*const c_void, NtCreateKeyFn>(
        ORIG_NT_CREATE_KEY.load(Ordering::SeqCst) as *const c_void,
    );
    if !IN_HOOK.with(|f| f.get()) {
        if let Some(st) = registry_deny_precheck(desired_access, object_attributes, 2, create_options)
        {
            return st;
        }
    }
    let status = orig(
        key_handle,
        desired_access,
        object_attributes,
        title_index,
        class,
        create_options,
        disposition,
    );
    if status != STATUS_ACCESS_DENIED {
        return status;
    }
    match escalate_registry(desired_access, object_attributes, 2, create_options) {
        Escalation::Handle(h) => {
            if !key_handle.is_null() {
                *key_handle = h as HANDLE;
            }
            if !disposition.is_null() {
                // REG_OPENED_EXISTING_KEY (broker does not distinguish creation
                // in the handle reply).
                *disposition = 2;
            }
            STATUS_SUCCESS
        }
        Escalation::Retry => orig(
            key_handle,
            desired_access,
            object_attributes,
            title_index,
            class,
            create_options,
            disposition,
        ),
        Escalation::Deny(st) => st,
    }
}

unsafe extern "system" fn hook_nt_open_key(
    key_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
) -> i32 {
    let orig = std::mem::transmute::<*const c_void, NtOpenKeyFn>(
        ORIG_NT_OPEN_KEY.load(Ordering::SeqCst) as *const c_void,
    );
    if !IN_HOOK.with(|f| f.get()) {
        if let Some(st) = registry_deny_precheck(desired_access, object_attributes, 1, 0) {
            return st;
        }
    }
    let status = orig(key_handle, desired_access, object_attributes);
    if status != STATUS_ACCESS_DENIED {
        return status;
    }
    match escalate_registry(desired_access, object_attributes, 1, 0) {
        Escalation::Handle(h) => {
            if !key_handle.is_null() {
                *key_handle = h as HANDLE;
            }
            STATUS_SUCCESS
        }
        Escalation::Retry => orig(key_handle, desired_access, object_attributes),
        Escalation::Deny(st) => st,
    }
}

unsafe extern "system" fn hook_nt_open_key_ex(
    key_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    open_options: u32,
) -> i32 {
    let orig = std::mem::transmute::<*const c_void, NtOpenKeyExFn>(
        ORIG_NT_OPEN_KEY_EX.load(Ordering::SeqCst) as *const c_void,
    );
    if !IN_HOOK.with(|f| f.get()) {
        if let Some(st) = registry_deny_precheck(desired_access, object_attributes, 1, open_options)
        {
            return st;
        }
    }
    let status = orig(key_handle, desired_access, object_attributes, open_options);
    if status != STATUS_ACCESS_DENIED {
        return status;
    }
    match escalate_registry(desired_access, object_attributes, 1, open_options) {
        Escalation::Handle(h) => {
            if !key_handle.is_null() {
                *key_handle = h as HANDLE;
            }
            STATUS_SUCCESS
        }
        Escalation::Retry => orig(key_handle, desired_access, object_attributes, open_options),
        Escalation::Deny(st) => st,
    }
}

unsafe fn escalate(
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
) -> Escalation {
    let lookup = create_disposition == FILE_OPEN && lookup::only_lists(desired_access, create_options);
    let result = escalate_with(
        desired_access,
        object_attributes,
        share_access,
        create_disposition,
        create_options,
        if lookup { hook::FLAG_LOOKUP } else { 0 },
    );
    if let (true, Escalation::Handle(folder)) = (lookup, &result) {
        lookup::opened(*folder as HANDLE);
    }
    result
}

unsafe fn escalate_with(
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    flags: u32,
) -> Escalation {
    let _guard = match enter_hook() {
        Some(g) => g,
        None => return Escalation::Deny(STATUS_ACCESS_DENIED),
    };
    let pipe = PIPE.load(Ordering::SeqCst);
    if pipe.is_null() {
        return Escalation::Deny(STATUS_ACCESS_DENIED);
    }
    let Some(path) = resolve_path(object_attributes) else {
        return Escalation::Deny(STATUS_ACCESS_DENIED);
    };
    let request_id = NEXT_REQUEST.fetch_add(1, Ordering::SeqCst);
    let probe = (desired_access & !(FILE_READ_ATTRIBUTES | SYNCHRONIZE | READ_CONTROL)) == 0
        && create_disposition == FILE_OPEN;
    let meta = RequestMeta {
        pid: GetCurrentProcessId(),
        desired_access,
        share_access,
        disposition: create_disposition,
        options: create_options,
        flags: flags | if probe { hook::FLAG_PROBE } else { 0 },
    };
    let reply = with_frame(|frame_cell| {
        let mut frame = frame_cell.borrow_mut();
        let need = hook::HEADER_LEN + 28 + path.len() * 2;
        if frame.len() < need {
            frame.resize(need, 0);
        }
        let Some(n) = hook::encode_request(request_id, &meta, &path, &mut frame) else {
            return None;
        };
        let _lock = PIPE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            let ok = write_all(pipe, &frame[..n]);
            if ok {
                read_reply(pipe, request_id)
            } else {
                None
            }
        }
    });
    match reply {
        Some(Reply::Handle(h)) => Escalation::Handle(h),
        Some(Reply::Retry) => Escalation::Retry,
        Some(Reply::Deny(st)) => Escalation::Deny(if st == 0 { STATUS_ACCESS_DENIED } else { st }),
        Some(Reply::Pong)
        | Some(Reply::Ping)
        | Some(Reply::ChildHook)
        | Some(Reply::ChildSkip)
        | None => Escalation::Deny(STATUS_ACCESS_DENIED),
    }
}

unsafe fn write_all(pipe: HANDLE, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        let mut written = 0u32;
        if WriteFile(pipe, data.as_ptr(), data.len() as u32, &mut written, null_mut()) == 0 {
            return false;
        }
        if written == 0 {
            return false;
        }
        data = &data[written as usize..];
    }
    true
}

unsafe fn read_exact(pipe: HANDLE, buf: &mut [u8]) -> bool {
    let mut off = 0usize;
    while off < buf.len() {
        let mut n = 0u32;
        if ReadFile(
            pipe,
            buf[off..].as_mut_ptr(),
            (buf.len() - off) as u32,
            &mut n,
            null_mut(),
        ) == 0
        {
            return false;
        }
        if n == 0 {
            return false;
        }
        off += n as usize;
    }
    true
}

unsafe fn read_reply(pipe: HANDLE, request_id: u64) -> Option<Reply> {
    let mut hbuf = [0u8; hook::HEADER_LEN];
    if !read_exact(pipe, &mut hbuf) {
        return None;
    }
    let header = Header::from_bytes(&hbuf)?;
    if header.request_id != request_id || header.len as usize > 64 {
        return None;
    }
    let mut payload = [0u8; 64];
    let len = header.len as usize;
    if len > 0 && !read_exact(pipe, &mut payload[..len]) {
        return None;
    }
    hook::decode_reply(header, &payload[..len])
}

/// True when the object path is under a root whose opens are always mediated
/// by the broker (used for bind-mounted folders in VM/container hosts whose
/// guest ACL changes are not persisted to the host).
unsafe fn force_root_matches(object_attributes: *mut ObjectAttributes) -> bool {
    let Some(roots) = FORCE_ROOTS.get() else {
        return false;
    };
    if roots.is_empty() || object_attributes.is_null() {
        return false;
    }
    let Some(path) = resolve_path(object_attributes) else {
        return false;
    };
    let raw = String::from_utf16_lossy(&path).replace('/', "\\").to_ascii_lowercase();
    let p = raw
        .strip_prefix("\\\\?\\")
        .or_else(|| raw.strip_prefix("\\??\\"))
        .unwrap_or(&raw);
    roots.iter().any(|root| {
        let r = root
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if r.is_empty() {
            return false;
        }
        p == r || (p.len() > r.len() && p.starts_with(&r) && p.as_bytes()[r.len()] == b'\\')
    })
}

unsafe fn force_path_exists(object_attributes: *mut ObjectAttributes) -> bool {
    if object_attributes.is_null() {
        return false;
    }
    let Some(path) = resolve_path(object_attributes) else {
        return false;
    };
    let w: Vec<u16> = path.into_iter().chain(std::iter::once(0)).collect();
    let attrs = GetFileAttributesW(w.as_ptr());
    attrs != INVALID_FILE_ATTRIBUTES
}

/// Broker-enforced deny rules must win even when the kernel would allow the
/// open (standing ACL grants or AAC-readable folders). If the path matches a
/// deny pattern, ask the broker (which logs and denies) before the original
/// syscall runs.
unsafe fn deny_precheck(
    desired_access: u32,
    object_attributes: *mut ObjectAttributes,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
) -> Option<i32> {
    let patterns = DENY_PATTERNS.get()?;
    if patterns.is_empty() {
        return None;
    }
    let _guard = enter_hook()?;
    let path = resolve_path(object_attributes)?;
    let path_str = String::from_utf16_lossy(&path);
    if !deny_matches(patterns, &path_str) {
        return None;
    }
    // Ask the broker so the denial is audited and emitted as access.denied.
    let pipe = PIPE.load(Ordering::SeqCst);
    if pipe.is_null() {
        return Some(STATUS_ACCESS_DENIED);
    }
    let request_id = NEXT_REQUEST.fetch_add(1, Ordering::SeqCst);
    let meta = RequestMeta {
        pid: GetCurrentProcessId(),
        desired_access,
        share_access,
        disposition: create_disposition,
        options: create_options,
        flags: 0,
    };
    let reply = with_frame(|frame_cell| {
        let mut frame = frame_cell.borrow_mut();
        let need = hook::HEADER_LEN + 28 + path.len() * 2;
        if frame.len() < need {
            frame.resize(need, 0);
        }
        let n = hook::encode_request(request_id, &meta, &path, &mut frame)?;
        let _lock = PIPE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if write_all(pipe, &frame[..n]) {
            read_reply(pipe, request_id)
        } else {
            None
        }
    });
    match reply {
        Some(Reply::Handle(_)) => {
            // Broker should never allow a deny match; fail closed.
            Some(STATUS_ACCESS_DENIED)
        }
        Some(Reply::Deny(st)) => Some(if st == 0 { STATUS_ACCESS_DENIED } else { st }),
        _ => Some(STATUS_ACCESS_DENIED),
    }
}

fn deny_matches(patterns: &[String], path: &str) -> bool {
    let mut p = path.replace('\\', "/").to_ascii_lowercase();
    if let Some(rest) = p.strip_prefix("//?/") {
        p = rest.to_string();
    } else if let Some(rest) = p.strip_prefix("/??/") {
        p = rest.to_string();
    }
    let p = p.trim_end_matches('/').to_string();
    let psegs: Vec<&str> = p.split('/').collect();
    patterns.iter().any(|pat| {
        let pat = pat.replace('\\', "/").to_ascii_lowercase();
        let pat = pat.trim_end_matches('/');
        let gsegs: Vec<&str> = pat.split('/').collect();
        seg_match(&gsegs, &psegs)
    })
}

fn seg_match(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        // '**' matches zero or more path segments.
        if seg_match(&pat[1..], path) {
            return true;
        }
        if !path.is_empty() && seg_match(pat, &path[1..]) {
            return true;
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    wildcard_segment(pat[0], path[0]) && seg_match(&pat[1..], &path[1..])
}

fn wildcard_segment(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

// ---------------------------------------------------------------------------
// Child process injection (NtCreateUserProcess)

type NtCreateUserProcessFn = unsafe extern "system" fn(
    *mut HANDLE,
    *mut HANDLE,
    u32,
    u32,
    *mut c_void,
    *mut c_void,
    u32,
    u32,
    *mut c_void,
    *mut c_void,
    *mut c_void,
) -> i32;

unsafe fn read_unicode_at(base: *const u8, offset: usize) -> Vec<u16> {
    let us = base.add(offset) as *const UnicodeString;
    let us = &*us;
    if us.buffer.is_null() || us.length == 0 || us.length > 32767 * 2 {
        return Vec::new();
    }
    std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize).to_vec()
}

unsafe fn read_process_params(process_parameters: *mut c_void) -> (Vec<u16>, Vec<u16>) {
    if process_parameters.is_null() {
        return (Vec::new(), Vec::new());
    }
    let base = process_parameters as *const u8;
    // RTL_USER_PROCESS_PARAMETERS (x64): ImagePathName at 0x60, CommandLine at 0x70.
    let image = read_unicode_at(base, 0x60);
    let cmdline = read_unicode_at(base, 0x70);
    (image, cmdline)
}

unsafe fn read_mitigation_policy(attribute_list: *mut c_void) -> u64 {
    if attribute_list.is_null() {
        return 0;
    }
    let total = *(attribute_list as *const usize);
    if total < 8 || total > 0x10000 {
        return 0;
    }
    let base = attribute_list as *const u8;
    let mut off = 8usize;
    let mut policy = 0u64;
    while off + 32 <= total {
        let attr = *(base.add(off) as *const usize);
        let size = *(base.add(off + 8) as *const usize);
        let value = *(base.add(off + 16) as *const usize);
        if attr == 0x0002_0010 && size >= 4 {
            // PS_ATTRIBUTE_MITIGATION_OPTIONS
            policy = value as u64;
        }
        off += 32;
    }
    policy
}

fn mitigation_blocks_hook(policy: u64) -> bool {
    // Prohibit dynamic code (bits 36..37) and block non-Microsoft binaries
    // (bits 44..45): ALWAYS_ON (1) or ON_ALLOW_OPT_OUT / ALLOW_STORE (3).
    let dyn_code = (policy >> 36) & 3;
    let non_ms = (policy >> 44) & 3;
    matches!(dyn_code, 1 | 3) || matches!(non_ms, 1 | 3)
}

unsafe fn send_event(message: &str) {
    let pipe = PIPE.load(Ordering::SeqCst);
    if pipe.is_null() {
        return;
    }
    let units: Vec<u16> = message.encode_utf16().collect();
    let rid = NEXT_REQUEST.fetch_add(1, Ordering::SeqCst);
    with_frame(|frame_cell| {
        let mut frame = frame_cell.borrow_mut();
        let need = hook::HEADER_LEN + 2 + units.len() * 2;
        if frame.len() < need {
            frame.resize(need, 0);
        }
        if let Some(n) = hook::encode_event(rid, &units, &mut frame) {
            let _lock = PIPE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            write_all(pipe, &frame[..n]);
        }
    });
}

/// Whether this process belongs to a sandbox that wants its frames copied.
fn capturing() -> bool {
    STARTUP.get().is_some_and(|s| s.capture_frames)
}

unsafe fn send_frame_buffer(window: u64, section: u64) {
    let pipe = PIPE.load(Ordering::SeqCst);
    if pipe.is_null() {
        return;
    }
    let rid = NEXT_REQUEST.fetch_add(1, Ordering::SeqCst);
    let frame = hook::encode_frame_buffer(rid, window, section);
    let _lock = PIPE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    write_all(pipe, &frame);
}

unsafe fn query_child_policy(
    pipe: HANDLE,
    pid: u32,
    image: &[u16],
    cmdline: &[u16],
) -> Option<Reply> {
    let rid = NEXT_REQUEST.fetch_add(1, Ordering::SeqCst);
    let image = &image[..image.len().min(4096)];
    let cmdline = &cmdline[..cmdline.len().min(8192)];
    with_frame(|frame_cell| {
        let mut frame = frame_cell.borrow_mut();
        let need = hook::HEADER_LEN + 4 + 2 + image.len() * 2 + 2 + cmdline.len() * 2;
        if frame.len() < need {
            frame.resize(need, 0);
        }
        let n = hook::encode_child_query(rid, pid, image, cmdline, &mut frame)?;
        let _lock = PIPE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if write_all(pipe, &frame[..n]) {
            read_reply(pipe, rid)
        } else {
            None
        }
    })
}

unsafe fn inject_child(child: HANDLE, image: &[u16]) {
    let pid = GetProcessId(child);
    if pid == 0 {
        return;
    }
    // Re-open with the access Detours needs (the returned handle may be limited).
    const ACCESS: u32 = 0x0008 | 0x0020 | 0x0010 | 0x0400 | 0x0200 | 0x0040 | 0x1000;
    let h = OpenProcess(ACCESS, 0, pid);
    if h.is_null() {
        return;
    }
    let result = (|| -> bool {
        let Some(startup) = STARTUP.get() else {
            return false;
        };
        let payload = hook::encode_startup_block(
            &startup.sandbox_id,
            &startup.pipe_name,
            &startup.user_sid,
            &startup.deny_patterns,
            &startup.registry_deny_patterns,
            &startup.enforce_roots,
            startup.capture_frames,
        );
        let g = hook::PAYLOAD_GUID;
        let guid = detours_sys::_GUID {
            Data1: g.0,
            Data2: g.1,
            Data3: g.2,
            Data4: g.3,
        };
        let Some(dll) = DLL_PATH.get() else {
            return false;
        };
        if lowbox_inject::attach_dll(h, dll).is_err() {
            return false;
        }
        detours_sys::DetourCopyPayloadToProcess(
            h,
            &guid,
            payload.as_ptr() as *mut c_void,
            (payload.len() * 2) as u32,
        ) != 0
    })();
    if !result {
        let image_str = String::from_utf16_lossy(image);
        send_event(&format!("inject.skipped|{}|detours_failed", image_str));
    }
    CloseHandle(h);
}

unsafe extern "system" fn hook_nt_create_user_process(
    process_handle: *mut HANDLE,
    thread_handle: *mut HANDLE,
    process_desired_access: u32,
    thread_desired_access: u32,
    process_object_attributes: *mut c_void,
    thread_object_attributes: *mut c_void,
    process_flags: u32,
    thread_flags: u32,
    process_parameters: *mut c_void,
    create_info: *mut c_void,
    attribute_list: *mut c_void,
) -> i32 {
    let orig = std::mem::transmute::<*const c_void, NtCreateUserProcessFn>(
        ORIG_NT_CREATE_USER_PROCESS.load(Ordering::SeqCst) as *const c_void,
    );
    // Reentrant calls (our own injection helpers) pass straight through.
    if IN_HOOK.with(|f| f.get()) {
        return orig(
            process_handle,
            thread_handle,
            process_desired_access,
            thread_desired_access,
            process_object_attributes,
            thread_object_attributes,
            process_flags,
            thread_flags,
            process_parameters,
            create_info,
            attribute_list,
        );
    }
    let (image, cmdline) = read_process_params(process_parameters);
    let policy = read_mitigation_policy(attribute_list);
    let status = orig(
        process_handle,
        thread_handle,
        process_desired_access,
        thread_desired_access,
        process_object_attributes,
        thread_object_attributes,
        process_flags,
        thread_flags,
        process_parameters,
        create_info,
        attribute_list,
    );
    if status < 0 || process_handle.is_null() || (*process_handle).is_null() {
        return status;
    }
    if image.is_empty() {
        return status;
    }
    let Some(_guard) = enter_hook() else {
        return status;
    };
    let pipe = PIPE.load(Ordering::SeqCst);
    if pipe.is_null() {
        return status;
    }
    if mitigation_blocks_hook(policy) {
        let image_str = String::from_utf16_lossy(&image);
        send_event(&format!("inject.skipped|{}|mitigation", image_str));
        return status;
    }
    match query_child_policy(pipe, GetCurrentProcessId(), &image, &cmdline) {
        Some(Reply::ChildHook) => {
            inject_child(*process_handle, &image);
        }
        _ => {}
    }
    status
}

/// Resolve the NT path for ObjectAttributes into UTF-16, using the root
/// directory handle when present.
unsafe fn resolve_path(oa: *mut ObjectAttributes) -> Option<Vec<u16>> {
    let oa = &*oa;
    let us = oa.object_name;
    if us.is_null() {
        return None;
    }
    let us = &*us;
    if us.buffer.is_null() || us.length == 0 {
        return None;
    }
    let name = std::slice::from_raw_parts(us.buffer, (us.length / 2) as usize);
    if oa.root_directory.is_null() || oa.root_directory == INVALID_HANDLE_VALUE {
        return Some(name.to_vec());
    }
    // Absolute name overrides root directory.
    if name[0] == b'\\' as u16 || (name.len() >= 2 && name[1] == b':' as u16) {
        return Some(name.to_vec());
    }
    let mut root_buf = [0u16; 1024];
    let n = GetFinalPathNameByHandleW(
        oa.root_directory,
        root_buf.as_mut_ptr(),
        root_buf.len() as u32,
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
    );
    if n == 0 || n as usize >= root_buf.len() {
        return None;
    }
    let mut out: Vec<u16> = Vec::with_capacity(n as usize + 1 + name.len());
    out.extend_from_slice(&root_buf[..n as usize]);
    if !out.ends_with(&[b'\\' as u16]) {
        out.push(b'\\' as u16);
    }
    out.extend_from_slice(name);
    Some(out)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_globs_match() {
        let pats = vec![
            "**/.env".to_string(),
            "c:/users/x/.ssh/**".to_string(),
            "c:/work/**/*.pfx".to_string(),
        ];
        assert!(deny_matches(&pats, r"C:\work\proj\.env"));
        assert!(deny_matches(&pats, r"C:\Users\X\.ssh\id_rsa"));
        assert!(deny_matches(&pats, r"C:\work\a\b\c.pfx"));
        assert!(!deny_matches(&pats, r"C:\work\a\b\c.txt"));
        assert!(!deny_matches(&pats, r"C:\work\.env.local"));
    }

    #[test]
    fn wildcard_segment_matches() {
        assert!(wildcard_segment("*.pfx", "a.pfx"));
        assert!(wildcard_segment("a?c", "abc"));
        assert!(!wildcard_segment("a?c", "ac"));
        assert!(wildcard_segment("*", "anything"));
        assert!(wildcard_segment("--type=*", "--type=renderer"));
        assert!(wildcard_segment("**", "x"));
    }
}
