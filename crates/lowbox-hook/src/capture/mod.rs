//! Copies of presented GPU frames for the broker's screenshots.
//!
//! An agent session has no desktop compositor, so what a program presents never
//! reaches a surface anything else can read. Each frame is copied just before it
//! is presented into a shared section, one per window, which the broker maps.
//! OpenGL, Direct3D 9 and DXGI are intercepted with detours; Vulkan through a layer.

use std::ffi::c_void;
use std::sync::atomic::{fence, AtomicPtr, Ordering};
use std::sync::{Mutex, MutexGuard};

use lowbox_proto::hook;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, FILE_MAP_WRITE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::GetCurrentThread;
use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

mod d3d9;
mod dxgi;
mod gl;
pub mod vulkan;

/// Largest frame edge accepted from a swapchain.
const MAX_EDGE: u32 = 16384;

struct Section {
    window: usize,
    view: *mut u8,
    pixels: usize,
}

// The view is only touched while SECTIONS is locked.
unsafe impl Send for Section {}

static SECTIONS: Mutex<Vec<Section>> = Mutex::new(Vec::new());

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Writes one frame for `window`; `fill` receives `width * height * 4` bytes.
fn publish(window: usize, width: u32, height: u32, format: u32, api: u32, fill: impl FnOnce(&mut [u8])) {
    if window == 0 || width == 0 || height == 0 || width > MAX_EDGE || height > MAX_EDGE {
        return;
    }
    let pixels = width as usize * height as usize;
    let mut sections = lock(&SECTIONS);
    let index = match sections.iter().position(|s| s.window == window) {
        Some(i) if sections[i].pixels >= pixels => i,
        existing => {
            let Some(section) = (unsafe { create_section(window, pixels) }) else {
                return;
            };
            match existing {
                Some(i) => {
                    sections[i] = section;
                    i
                }
                None => {
                    sections.push(section);
                    sections.len() - 1
                }
            }
        }
    };
    let view = sections[index].view;
    unsafe {
        let words = view.cast::<u32>();
        let sequence = words.add(hook::FRAME_SEQUENCE);
        let started = sequence.read_volatile() | 1;
        sequence.write_volatile(started);
        fence(Ordering::Release);
        words.add(hook::FRAME_WIDTH).write_volatile(width);
        words.add(hook::FRAME_HEIGHT).write_volatile(height);
        words.add(hook::FRAME_FORMAT).write_volatile(format);
        words.add(hook::FRAME_API).write_volatile(api);
        fill(std::slice::from_raw_parts_mut(view.add(hook::FRAME_HEADER_LEN), pixels * 4));
        fence(Ordering::Release);
        sequence.write_volatile(started.wrapping_add(1));
    }
}

/// An unnamed section big enough for a full screen, announced to the broker.
/// Outgrown sections stay mapped: the broker may not have duplicated them yet.
unsafe fn create_section(window: usize, pixels: usize) -> Option<Section> {
    let screen = GetSystemMetrics(SM_CXSCREEN).max(0) as usize * GetSystemMetrics(SM_CYSCREEN).max(0) as usize;
    let pixels = pixels.max(screen);
    let size = (hook::FRAME_HEADER_LEN + pixels * 4) as u64;
    let handle = CreateFileMappingW(
        INVALID_HANDLE_VALUE,
        std::ptr::null(),
        PAGE_READWRITE,
        (size >> 32) as u32,
        size as u32,
        std::ptr::null(),
    );
    if handle.is_null() {
        return None;
    }
    let view = MapViewOfFile(handle, FILE_MAP_WRITE, 0, 0, 0).Value;
    if view.is_null() {
        CloseHandle(handle);
        return None;
    }
    crate::send_frame_buffer(window as u64, handle as u64);
    Some(Section {
        window,
        view: view.cast(),
        pixels,
    })
}

/// Redirects the function at `*original` to `hook`, leaving a callable
/// trampoline in `original`. Does nothing if it was already redirected.
unsafe fn detour(original: &AtomicPtr<c_void>, target: *const c_void, replacement: *const c_void) {
    if target.is_null()
        || original
            .compare_exchange(std::ptr::null_mut(), target as *mut c_void, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
    {
        return;
    }
    if detours_sys::DetourTransactionBegin() != 0 {
        return;
    }
    detours_sys::DetourUpdateThread(GetCurrentThread() as *mut _);
    detours_sys::DetourAttach(original.as_ptr().cast(), replacement as *mut _);
    detours_sys::DetourTransactionCommit();
}

unsafe fn export(module: HANDLE, name: &[u8]) -> *const c_void {
    match GetProcAddress(module, name.as_ptr()) {
        Some(f) => f as *const c_void,
        None => std::ptr::null(),
    }
}

/// The function a detoured slot now calls through to.
unsafe fn original<F: Copy>(slot: &AtomicPtr<c_void>) -> F {
    std::mem::transmute_copy(&slot.load(Ordering::SeqCst))
}

/// Function `index` of a COM object's vtable.
unsafe fn method(object: *mut c_void, index: usize) -> *const c_void {
    *(*object.cast::<*const *const c_void>()).add(index)
}

/// Copies the rows of a mapped, pitched surface into the packed frame.
unsafe fn unpack(mapped: *const u8, pitch: usize, out: &mut [u8], row: usize) {
    for (y, line) in out.chunks_exact_mut(row).enumerate() {
        std::ptr::copy_nonoverlapping(mapped.add(y * pitch), line.as_mut_ptr(), row);
    }
}

/// Hooks the graphics library `module` if it is one that presents frames.
unsafe fn module_loaded(name: &str, module: HANDLE) {
    if name.eq_ignore_ascii_case("opengl32.dll") {
        gl::install(module);
    } else if name.eq_ignore_ascii_case("dxgi.dll") {
        dxgi::install_factory(module);
    } else if name.eq_ignore_ascii_case("d3d11.dll") {
        dxgi::install_d3d11(module);
    } else if name.eq_ignore_ascii_case("d3d9.dll") {
        d3d9::install(module);
    }
}

#[repr(C)]
struct LoadedDll {
    flags: u32,
    full_name: *const crate::UnicodeString,
    base_name: *const crate::UnicodeString,
    base: HANDLE,
    size: u32,
}

unsafe extern "system" fn dll_notification(reason: u32, data: *const LoadedDll, _context: *mut c_void) {
    const LOADED: u32 = 1;
    if reason != LOADED || data.is_null() || (*data).base_name.is_null() {
        return;
    }
    let name = &*(*data).base_name;
    let units = std::slice::from_raw_parts(name.buffer, name.length as usize / 2);
    module_loaded(&String::from_utf16_lossy(units), (*data).base);
}

/// Hooks the graphics libraries already mapped and those loaded later.
pub unsafe fn install() {
    for name in ["opengl32.dll", "dxgi.dll", "d3d11.dll", "d3d9.dll"] {
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let module = GetModuleHandleW(wide.as_ptr());
        if !module.is_null() {
            module_loaded(name, module);
        }
    }
    let ntdll: Vec<u16> = "ntdll.dll".encode_utf16().chain(Some(0)).collect();
    let register = export(GetModuleHandleW(ntdll.as_ptr()), b"LdrRegisterDllNotification\0");
    if register.is_null() {
        return;
    }
    type Register = unsafe extern "system" fn(
        u32,
        unsafe extern "system" fn(u32, *const LoadedDll, *mut c_void),
        *mut c_void,
        *mut *mut c_void,
    ) -> i32;
    let register: Register = std::mem::transmute(register);
    let mut cookie = std::ptr::null_mut();
    register(0, dll_notification, std::ptr::null_mut(), &mut cookie);
}
