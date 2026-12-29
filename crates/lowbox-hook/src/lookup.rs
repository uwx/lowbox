//! Looking one name up in a folder above those the sandbox was granted.
//!
//! `FindFirstFile("W:\projects")` opens `W:\` for listing and asks for the entry
//! `projects`. Tools do this all the time to get the real spelling of their own
//! path. For such a folder the broker hands out a handle that reads attributes
//! only, so nothing can be listed with it. A query for one name is answered here
//! from the attributes of that file, which the broker checks as usual. Any other
//! query asks for the listing itself.

use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
    FileBasicInfo, BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, OPEN_EXISTING, VOLUME_NAME_DOS,
};
use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

use crate::{
    escalate_with, Escalation, IoStatusBlock, ObjectAttributes, UnicodeString, FILE_OPEN, FILE_READ_ATTRIBUTES,
    READ_CONTROL, STATUS_ACCESS_DENIED, STATUS_SUCCESS, SYNCHRONIZE,
};

const STATUS_NO_MORE_FILES: i32 = 0x8000_0006u32 as i32;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
const STATUS_NO_SUCH_FILE: i32 = 0xC000_000Fu32 as i32;
const FILE_LIST_DIRECTORY: u32 = 1;
const FILE_DIRECTORY_FILE: u32 = 1;
const SHARE_ALL: u32 = 7;

type QueryDirectory = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    *mut c_void,
    *mut c_void,
    *mut IoStatusBlock,
    *mut c_void,
    u32,
    u32,
    u8,
    *mut UnicodeString,
    u8,
) -> i32;
type QueryDirectoryEx = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    *mut c_void,
    *mut c_void,
    *mut IoStatusBlock,
    *mut c_void,
    u32,
    u32,
    u32,
    *mut UnicodeString,
) -> i32;

static QUERY: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static QUERY_EX: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

/// What became of a folder handle that cannot list.
enum Progress {
    /// The one name was reported; the next query ends the search.
    Answered,
    /// The listing was allowed, through this handle.
    Listing(usize),
}
static PROGRESS: Mutex<Option<HashMap<usize, Progress>>> = Mutex::new(None);

fn progress<R>(f: impl FnOnce(&mut HashMap<usize, Progress>) -> R) -> R {
    f(PROGRESS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new))
}

unsafe fn forget(folder: HANDLE) {
    if let Some(Progress::Listing(handle)) = progress(|p| p.remove(&(folder as usize))) {
        CloseHandle(handle as HANDLE);
    }
}

/// Whether an open only wants to list a folder, so may get a handle for lookups.
pub fn only_lists(access: u32, options: u32) -> bool {
    access & FILE_LIST_DIRECTORY != 0
        && access & !(FILE_LIST_DIRECTORY | SYNCHRONIZE | FILE_READ_ATTRIBUTES | READ_CONTROL) == 0
        && options & FILE_DIRECTORY_FILE != 0
}

/// A folder was opened by the broker. Its handle value may have been used before.
pub unsafe fn opened(folder: HANDLE) {
    forget(folder);
}

unsafe fn final_path(file: HANDLE) -> Option<Vec<u16>> {
    let mut buffer = vec![0u16; 1024];
    loop {
        let n = GetFinalPathNameByHandleW(
            file,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        ) as usize;
        if n == 0 {
            return None;
        }
        if n < buffer.len() {
            buffer.truncate(n);
            return Some(buffer);
        }
        buffer.resize(n + 1, 0);
    }
}

/// Offsets in one directory entry of an information class: the extended
/// attribute size (or reparse tag), the file ID with its length, and the name.
fn layout(class: u32) -> Option<(Option<usize>, Option<(usize, usize)>, usize)> {
    Some(match class {
        1 => (None, None, 64),
        2 => (Some(64), None, 68),
        3 => (Some(64), None, 94),
        37 => (Some(64), Some((96, 8)), 104),
        38 => (Some(64), Some((72, 8)), 80),
        60 => (Some(68), Some((72, 16)), 88),
        63 => (Some(68), Some((72, 16)), 114),
        _ => return None,
    })
}

/// The entry for `name` in `folder`, as the file system would report it.
unsafe fn entry(folder: &[u16], name: &[u16], class: u32) -> Result<Vec<u8>, i32> {
    let (tag_at, id_at, name_at) = layout(class).ok_or(STATUS_ACCESS_DENIED)?;
    let mut path = folder.to_vec();
    if path.last() != Some(&(b'\\' as u16)) {
        path.push(b'\\' as u16);
    }
    path.extend_from_slice(name);
    path.push(0);
    let file = CreateFileW(
        path.as_ptr(),
        FILE_READ_ATTRIBUTES,
        SHARE_ALL,
        std::ptr::null(),
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        null_mut(),
    );
    if file == INVALID_HANDLE_VALUE {
        return Err(match std::io::Error::last_os_error().raw_os_error() {
            Some(2 | 3) => STATUS_NO_SUCH_FILE,
            _ => STATUS_ACCESS_DENIED,
        });
    }
    let mut basic: FILE_BASIC_INFO = std::mem::zeroed();
    let mut by_handle: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
    let ok = GetFileInformationByHandleEx(
        file,
        FileBasicInfo,
        &mut basic as *mut _ as *mut c_void,
        std::mem::size_of::<FILE_BASIC_INFO>() as u32,
    ) != 0
        && GetFileInformationByHandle(file, &mut by_handle) != 0;
    let real = final_path(file);
    CloseHandle(file);
    let (true, Some(real)) = (ok, real) else {
        return Err(STATUS_ACCESS_DENIED);
    };
    let name = real.rsplit(|&u| u == b'\\' as u16).next().unwrap_or(name);

    let mut out = vec![0u8; name_at + name.len() * 2];
    let mut put = |at: usize, bytes: &[u8]| out[at..at + bytes.len()].copy_from_slice(bytes);
    put(8, &basic.CreationTime.to_ne_bytes());
    put(16, &basic.LastAccessTime.to_ne_bytes());
    put(24, &basic.LastWriteTime.to_ne_bytes());
    put(32, &basic.ChangeTime.to_ne_bytes());
    let size = (by_handle.nFileSizeHigh as u64) << 32 | by_handle.nFileSizeLow as u64;
    put(40, &size.to_ne_bytes());
    put(48, &size.next_multiple_of(4096).to_ne_bytes());
    put(56, &basic.FileAttributes.to_ne_bytes());
    put(60, &((name.len() * 2) as u32).to_ne_bytes());
    // The broker refuses reparse points, so there is no tag to report.
    if let Some(at) = tag_at {
        put(at, &0u32.to_ne_bytes());
    }
    if let Some((at, _)) = id_at {
        let id = (by_handle.nFileIndexHigh as u64) << 32 | by_handle.nFileIndexLow as u64;
        put(at, &id.to_ne_bytes());
    }
    for (i, unit) in name.iter().enumerate() {
        put(name_at + i * 2, &unit.to_ne_bytes());
    }
    Ok(out)
}

fn is_one_name(name: &[u16]) -> bool {
    !name.is_empty() && !name.iter().any(|&u| b"*?<>\"\\/".iter().any(|&b| u == b as u16))
}

/// Asks the broker for a handle that can list `folder`.
unsafe fn request_listing(folder: &[u16]) -> Result<HANDLE, i32> {
    // `\\?\W:\` as `\??\W:\`
    let mut path: Vec<u16> = r"\??\".encode_utf16().chain(folder.iter().skip(4).copied()).collect();
    let bytes = (path.len() * 2) as u16;
    let mut name = UnicodeString { length: bytes, maximum_length: bytes, buffer: path.as_mut_ptr() };
    let mut attributes = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: null_mut(),
        object_name: &mut name,
        attributes: 0x40, // OBJ_CASE_INSENSITIVE
        security_descriptor: null_mut(),
        security_quality_of_service: null_mut(),
    };
    match escalate_with(FILE_LIST_DIRECTORY | SYNCHRONIZE, &mut attributes, SHARE_ALL, FILE_OPEN, FILE_DIRECTORY_FILE, 0) {
        Escalation::Handle(handle) => Ok(handle as HANDLE),
        Escalation::Deny(status) => Err(status),
        Escalation::Retry => Err(STATUS_ACCESS_DENIED),
    }
}

/// Finishes a query that failed because `folder` cannot list.
unsafe fn answer(
    folder: HANDLE,
    status: *mut IoStatusBlock,
    buffer: *mut c_void,
    length: u32,
    class: u32,
    filter: *mut UnicodeString,
    query: impl Fn(HANDLE) -> i32,
) -> i32 {
    let filter = filter
        .as_ref()
        .filter(|f| !f.buffer.is_null() && f.length > 0)
        .map(|f| std::slice::from_raw_parts(f.buffer, f.length as usize / 2));
    if filter.is_none() {
        let next = progress(|p| match p.get(&(folder as usize)) {
            Some(Progress::Answered) => Some(None),
            Some(Progress::Listing(handle)) => Some(Some(*handle)),
            None => None,
        });
        match next {
            Some(None) => return STATUS_NO_MORE_FILES,
            Some(Some(handle)) => {
                let result = query(handle as HANDLE);
                if result == STATUS_NO_MORE_FILES {
                    forget(folder);
                    progress(|p| p.insert(folder as usize, Progress::Answered));
                }
                return result;
            }
            None => {}
        }
    }
    let Some(path) = final_path(folder) else {
        return STATUS_ACCESS_DENIED;
    };
    forget(folder);
    if let Some(name) = filter.filter(|name| is_one_name(name) && layout(class).is_some()) {
        let entry = match entry(&path, name, class) {
            Ok(entry) => entry,
            Err(status) => return status,
        };
        if buffer.is_null() || status.is_null() || entry.len() > length as usize {
            return STATUS_BUFFER_OVERFLOW;
        }
        std::ptr::copy_nonoverlapping(entry.as_ptr(), buffer.cast(), entry.len());
        (*status).anonymous.status = STATUS_SUCCESS;
        (*status).information = entry.len();
        progress(|p| p.insert(folder as usize, Progress::Answered));
        return STATUS_SUCCESS;
    }
    match request_listing(&path) {
        Ok(handle) => {
            progress(|p| p.insert(folder as usize, Progress::Listing(handle as usize)));
            query(handle)
        }
        Err(status) => status,
    }
}

unsafe extern "system" fn query_directory(
    folder: HANDLE,
    event: HANDLE,
    apc: *mut c_void,
    context: *mut c_void,
    status: *mut IoStatusBlock,
    buffer: *mut c_void,
    length: u32,
    class: u32,
    single: u8,
    filter: *mut UnicodeString,
    restart: u8,
) -> i32 {
    let next: QueryDirectory = std::mem::transmute(QUERY.load(Ordering::SeqCst));
    let query = |folder| next(folder, event, apc, context, status, buffer, length, class, single, filter, restart);
    let result = query(folder);
    if result != STATUS_ACCESS_DENIED || !apc.is_null() {
        return result;
    }
    answer(folder, status, buffer, length, class, filter, query)
}

unsafe extern "system" fn query_directory_ex(
    folder: HANDLE,
    event: HANDLE,
    apc: *mut c_void,
    context: *mut c_void,
    status: *mut IoStatusBlock,
    buffer: *mut c_void,
    length: u32,
    class: u32,
    flags: u32,
    filter: *mut UnicodeString,
) -> i32 {
    let next: QueryDirectoryEx = std::mem::transmute(QUERY_EX.load(Ordering::SeqCst));
    let query = |folder| next(folder, event, apc, context, status, buffer, length, class, flags, filter);
    let result = query(folder);
    if result != STATUS_ACCESS_DENIED || !apc.is_null() {
        return result;
    }
    answer(folder, status, buffer, length, class, filter, query)
}

/// Adds the hooks to the current Detours transaction.
pub unsafe fn attach(ntdll: HANDLE) {
    for (original, symbol, hook) in [
        (&QUERY, b"NtQueryDirectoryFile\0".as_slice(), query_directory as *const () as *mut c_void),
        (&QUERY_EX, b"NtQueryDirectoryFileEx\0".as_slice(), query_directory_ex as *const () as *mut c_void),
    ] {
        if let Some(target) = GetProcAddress(ntdll, symbol.as_ptr()) {
            original.store(target as *const () as *mut c_void, Ordering::SeqCst);
            detours_sys::DetourAttach(original.as_ptr(), hook);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_is_a_listing_and_a_name_is_a_lookup() {
        let one = |name: &str| is_one_name(&name.encode_utf16().collect::<Vec<_>>());
        assert!(one("projects") && one("My Files.txt"));
        assert!(!one("*") && !one("a?") && !one("<.txt") && !one(""));
        assert!(only_lists(0x10_0001, 0x4021)); // FindFirstFile
        assert!(!only_lists(0x10_0081 | 0x20, 0x4021), "traversing is more than listing");
        assert!(!only_lists(0x10_0001, 0x20), "may be a file");
    }

    /// Entries made here must match what the file system itself writes.
    #[test]
    fn entries_equal_real_ones() {
        let dir = std::env::temp_dir().join(format!("lowbox-lookup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("MiXed.txt"), b"12345").unwrap();
        let wide = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        let name: Vec<u16> = wide("MiXed.txt");
        unsafe {
            let ntdll = windows_sys::Win32::System::LibraryLoader::GetModuleHandleA(b"ntdll.dll\0".as_ptr());
            let query: QueryDirectory =
                std::mem::transmute(GetProcAddress(ntdll, b"NtQueryDirectoryFile\0".as_ptr()).unwrap());
            for class in [1, 2, 3, 37, 38, 60, 63] {
                let path: Vec<u16> = dir.as_os_str().to_string_lossy().encode_utf16().chain(Some(0)).collect();
                let folder = CreateFileW(
                    path.as_ptr(), FILE_LIST_DIRECTORY | SYNCHRONIZE, SHARE_ALL, std::ptr::null(),
                    OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, null_mut(),
                );
                let mut real = [0u64; 64];
                let mut status: IoStatusBlock = std::mem::zeroed();
                let mut wanted = name.clone();
                let bytes = (wanted.len() * 2) as u16;
                let mut filter = UnicodeString { length: bytes, maximum_length: bytes, buffer: wanted.as_mut_ptr() };
                let result = query(
                    folder, null_mut(), null_mut(), null_mut(), &mut status, real.as_mut_ptr().cast(), 512, class, 1,
                    &mut filter, 1,
                );
                assert_eq!(result, 0, "class {class}: {result:x}");
                let real = std::slice::from_raw_parts(real.as_ptr() as *const u8, status.information);
                let made = entry(&final_path(folder).unwrap(), &wide("mixed.TXT"), class).unwrap();
                CloseHandle(folder);
                let (_, id, at) = layout(class).unwrap();
                assert_eq!(made.len(), real.len(), "class {class}");
                assert_eq!(made[at..], real[at..], "name, class {class}");
                assert_eq!(made[24..32], real[24..32], "write time, class {class}");
                assert_eq!(made[40..48], real[40..48], "size, class {class}");
                assert_eq!(made[56..64], real[56..64], "attributes, class {class}");
                if let Some((at, _)) = id {
                    assert_eq!(made[at..at + 8], real[at..at + 8], "id, class {class}");
                }
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
