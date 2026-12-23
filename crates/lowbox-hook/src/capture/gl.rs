//! OpenGL: read the default framebuffer's back buffer in `wglSwapBuffers`.

use std::ffi::c_void;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::OnceLock;

use lowbox_proto::hook;
use windows_sys::Win32::Foundation::{HANDLE, HWND, RECT};
use windows_sys::Win32::Graphics::Gdi::{WindowFromDC, HDC};
use windows_sys::Win32::UI::WindowsAndMessaging::GetClientRect;

const BACK: u32 = 0x0405;
const RGBA: u32 = 0x1908;
const UNSIGNED_BYTE: u32 = 0x1401;
const READ_BUFFER: u32 = 0x0C02;
const PACK_ROW_LENGTH: u32 = 0x0D02;
const PACK_SKIP_ROWS: u32 = 0x0D03;
const PACK_SKIP_PIXELS: u32 = 0x0D04;
const PACK_ALIGNMENT: u32 = 0x0D05;
const PIXEL_PACK_BUFFER: u32 = 0x88EB;
const PIXEL_PACK_BUFFER_BINDING: u32 = 0x88ED;
const READ_FRAMEBUFFER: u32 = 0x8CA8;
const READ_FRAMEBUFFER_BINDING: u32 = 0x8CAA;

struct Api {
    get_integer: unsafe extern "system" fn(u32, *mut i32),
    read_buffer: unsafe extern "system" fn(u32),
    read_pixels: unsafe extern "system" fn(i32, i32, i32, i32, u32, u32, *mut c_void),
    pixel_store: unsafe extern "system" fn(u32, i32),
    get_proc: unsafe extern "system" fn(*const u8) -> *const c_void,
}

static API: OnceLock<Api> = OnceLock::new();
static SWAP_BUFFERS: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

pub unsafe fn install(module: HANDLE) {
    let get_integer = super::export(module, b"glGetIntegerv\0");
    let read_buffer = super::export(module, b"glReadBuffer\0");
    let read_pixels = super::export(module, b"glReadPixels\0");
    let pixel_store = super::export(module, b"glPixelStorei\0");
    let get_proc = super::export(module, b"wglGetProcAddress\0");
    if [get_integer, read_buffer, read_pixels, pixel_store, get_proc].iter().any(|p| p.is_null()) {
        return;
    }
    let _ = API.set(Api {
        get_integer: std::mem::transmute(get_integer),
        read_buffer: std::mem::transmute(read_buffer),
        read_pixels: std::mem::transmute(read_pixels),
        pixel_store: std::mem::transmute(pixel_store),
        get_proc: std::mem::transmute(get_proc),
    });
    super::detour(
        &SWAP_BUFFERS,
        super::export(module, b"wglSwapBuffers\0"),
        swap_buffers as *const c_void,
    );
}

unsafe extern "system" fn swap_buffers(dc: HDC) -> i32 {
    capture(dc);
    let original: unsafe extern "system" fn(HDC) -> i32 =
        std::mem::transmute(SWAP_BUFFERS.load(Ordering::SeqCst));
    original(dc)
}

unsafe fn capture(dc: HDC) {
    let Some(gl) = API.get() else { return };
    let window: HWND = WindowFromDC(dc);
    let mut rect: RECT = std::mem::zeroed();
    if window.is_null() || GetClientRect(window, &mut rect) == 0 {
        return;
    }
    let (width, height) = (rect.right.max(0), rect.bottom.max(0));
    // Buffer and framebuffer objects need entry points from the current context.
    type Bind = unsafe extern "system" fn(u32, u32);
    let bind = |name: &[u8]| {
        let p = (gl.get_proc)(name.as_ptr());
        (p as isize > 3).then(|| std::mem::transmute::<*const c_void, Bind>(p))
    };
    let bind_buffer = bind(b"glBindBuffer\0");
    let bind_framebuffer = bind(b"glBindFramebuffer\0");
    let get = |name: u32| {
        let mut value = 0;
        (gl.get_integer)(name, &mut value);
        value
    };
    let pack_buffer = bind_buffer.map(|_| get(PIXEL_PACK_BUFFER_BINDING));
    let framebuffer = bind_framebuffer.map(|_| get(READ_FRAMEBUFFER_BINDING));
    let store = [PACK_ALIGNMENT, PACK_ROW_LENGTH, PACK_SKIP_ROWS, PACK_SKIP_PIXELS].map(|n| (n, get(n)));
    if let Some(f) = bind_buffer {
        f(PIXEL_PACK_BUFFER, 0);
    }
    if let Some(f) = bind_framebuffer {
        f(READ_FRAMEBUFFER, 0);
    }
    let read = get(READ_BUFFER);
    (gl.read_buffer)(BACK);
    (gl.pixel_store)(PACK_ALIGNMENT, 4);
    (gl.pixel_store)(PACK_ROW_LENGTH, 0);
    (gl.pixel_store)(PACK_SKIP_ROWS, 0);
    (gl.pixel_store)(PACK_SKIP_PIXELS, 0);
    super::publish(
        window as usize,
        width as u32,
        height as u32,
        hook::PIXEL_RGBA8,
        hook::API_OPENGL,
        |out| {
            (gl.read_pixels)(0, 0, width, height, RGBA, UNSIGNED_BYTE, out.as_mut_ptr().cast());
            // OpenGL rows run bottom-up.
            let row = width as usize * 4;
            let mut lines = out.chunks_exact_mut(row);
            while let (Some(a), Some(b)) = (lines.next(), lines.next_back()) {
                a.swap_with_slice(b);
            }
        },
    );
    (gl.read_buffer)(read as u32);
    for (name, value) in store {
        (gl.pixel_store)(name, value);
    }
    if let (Some(f), Some(v)) = (bind_buffer, pack_buffer) {
        f(PIXEL_PACK_BUFFER, v as u32);
    }
    if let (Some(f), Some(v)) = (bind_framebuffer, framebuffer) {
        f(READ_FRAMEBUFFER, v as u32);
    }
}
