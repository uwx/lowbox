//! Makes a suspended process load a DLL before its other imports, with Detours.

use std::ffi::{c_void, CStr};
use std::io::{Error, Result};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{VirtualAllocEx, MEM_RESERVE, PAGE_NOACCESS};
use windows_sys::Win32::System::Threading::IsWow64Process;

// Links the Detours library that holds the function below.
extern crate detours_sys;

extern "system" {
    fn DetourUpdateProcessWithDllEx(
        process: HANDLE,
        module: *mut c_void,
        is_32_bit: i32,
        dlls: *const *const i8,
        count: u32,
    ) -> i32;
    fn NtQueryInformationProcess(
        process: HANDLE,
        class: u32,
        information: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

unsafe fn read<T: Copy>(process: HANDLE, address: usize) -> Result<T> {
    let mut value: T = std::mem::zeroed();
    let ok = ReadProcessMemory(
        process,
        address as *const c_void,
        &mut value as *mut T as *mut c_void,
        std::mem::size_of::<T>(),
        std::ptr::null_mut(),
    );
    if ok == 0 { Err(Error::last_os_error()) } else { Ok(value) }
}

/// Where the program itself is mapped, from the process environment block.
unsafe fn image_base(process: HANDLE) -> Result<usize> {
    // PROCESS_BASIC_INFORMATION; the second field is the PEB address.
    let mut information = [0usize; 6];
    let status = NtQueryInformationProcess(
        process,
        0,
        information.as_mut_ptr().cast(),
        std::mem::size_of_val(&information) as u32,
        std::ptr::null_mut(),
    );
    if status < 0 {
        return Err(Error::other(format!("NtQueryInformationProcess: {status:#x}")));
    }
    read(process, information[1] + 0x10)
}

/// The end of the program by Detours' reckoning, where it starts looking for
/// room for a new import table.
unsafe fn search_start(process: HANDLE, base: usize) -> Result<usize> {
    let header = base + read::<u32>(process, base + 0x3c)? as usize;
    // SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData, entry point, BaseOfCode
    let sizes: [u32; 5] = read(process, header + 24 + 4)?;
    let length = [sizes[0], sizes[1], sizes[2], sizes[4]].into_iter().fold(0u32, u32::wrapping_add);
    Ok(base + length as usize)
}

/// Whether Detours would refuse the free memory at `address`: Windows reports it
/// from the page start, and below `address` Detours computes a negative distance.
fn starts_inside_aligned_page(address: usize) -> bool {
    (1..0x1000).contains(&(address & 0xffff))
}

/// Adds `dll` to the imports of a process that has not run yet.
///
/// # Safety
/// `process` must be a live handle with query, memory read, write and operation
/// access.
pub unsafe fn attach_dll(process: HANDLE, dll: &CStr) -> Result<()> {
    let base = image_base(process)?;
    let start = search_start(process, base)?;
    if starts_inside_aligned_page(start) {
        // Taken, so the search moves on to the next page. No harm if it already is.
        VirtualAllocEx(process, (start & !0xfff) as *const c_void, 0x1000, MEM_RESERVE, PAGE_NOACCESS);
    }
    let mut is_32_bit = 0;
    if IsWow64Process(process, &mut is_32_bit) == 0 {
        return Err(Error::last_os_error());
    }
    // The module is named because Detours otherwise takes the last program image
    // it finds, which can be a payload copied into the process.
    let dlls = [dll.as_ptr()];
    if DetourUpdateProcessWithDllEx(process, base as *mut c_void, is_32_bit, dlls.as_ptr(), 1) == 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_start_within_the_first_page_of_a_block_is_avoided() {
        assert!(starts_inside_aligned_page(0x1_0079_0e00)); // Git's bash.exe
        assert!(!starts_inside_aligned_page(0x1_0079_0000));
        assert!(!starts_inside_aligned_page(0x1_0079_1000));
        assert!(!starts_inside_aligned_page(0x1_0043_de00));
    }
}
