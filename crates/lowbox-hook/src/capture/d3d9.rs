//! Direct3D 9 (hardware WPF, older games): copy the back buffer in `Present`.

use std::ffi::c_void;
use std::sync::atomic::AtomicPtr;

use lowbox_proto::hook;
use windows::core::{Interface, HRESULT};
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Direct3D9::*;

use super::{detour, export, method, original};

type Slot = AtomicPtr<c_void>;
const EMPTY: Slot = AtomicPtr::new(std::ptr::null_mut());
static CREATE: Slot = EMPTY;
static CREATE_EX: Slot = EMPTY;
static CREATE_DEVICE: Slot = EMPTY;
static CREATE_DEVICE_EX: Slot = EMPTY;
static PRESENT: Slot = EMPTY;
static PRESENT_EX: Slot = EMPTY;
static SWAPCHAIN_PRESENT: Slot = EMPTY;

pub unsafe fn install(module: windows_sys::Win32::Foundation::HANDLE) {
    detour(&CREATE, export(module, b"Direct3DCreate9\0"), create as *const c_void);
    detour(&CREATE_EX, export(module, b"Direct3DCreate9Ex\0"), create_ex as *const c_void);
}

unsafe fn hook_direct3d(object: *mut c_void) {
    if let Some(d3d) = IDirect3D9::from_raw_borrowed(&object) {
        detour(&CREATE_DEVICE, method(object, 16), create_device as *const c_void);
        if let Ok(ex) = d3d.cast::<IDirect3D9Ex>() {
            detour(&CREATE_DEVICE_EX, method(ex.as_raw(), 20), create_device_ex as *const c_void);
        }
    }
}

unsafe extern "system" fn create(sdk: u32) -> *mut c_void {
    let next: unsafe extern "system" fn(u32) -> *mut c_void = original(&CREATE);
    let object = next(sdk);
    hook_direct3d(object);
    object
}

unsafe extern "system" fn create_ex(sdk: u32, out: *mut *mut c_void) -> HRESULT {
    let next: unsafe extern "system" fn(u32, *mut *mut c_void) -> HRESULT = original(&CREATE_EX);
    let result = next(sdk, out);
    if result.is_ok() && !out.is_null() {
        hook_direct3d(*out);
    }
    result
}

unsafe fn hook_device(object: *mut c_void) {
    let Some(device) = IDirect3DDevice9::from_raw_borrowed(&object) else {
        return;
    };
    detour(&PRESENT, method(object, 17), present as *const c_void);
    if let Ok(ex) = device.cast::<IDirect3DDevice9Ex>() {
        detour(&PRESENT_EX, method(ex.as_raw(), 121), present_ex as *const c_void);
    }
    // Every swapchain of a device shares one implementation.
    if let Ok(chain) = device.GetSwapChain(0) {
        detour(&SWAPCHAIN_PRESENT, method(chain.as_raw(), 3), swapchain_present as *const c_void);
    }
}

type CreateDevice = unsafe extern "system" fn(
    *mut c_void,
    u32,
    i32,
    HWND,
    u32,
    *mut c_void,
    *mut *mut c_void,
) -> HRESULT;

unsafe extern "system" fn create_device(
    this: *mut c_void,
    adapter: u32,
    kind: i32,
    focus: HWND,
    flags: u32,
    parameters: *mut c_void,
    out: *mut *mut c_void,
) -> HRESULT {
    let next: CreateDevice = original(&CREATE_DEVICE);
    let result = next(this, adapter, kind, focus, flags, parameters, out);
    if result.is_ok() && !out.is_null() {
        hook_device(*out);
    }
    result
}

unsafe extern "system" fn create_device_ex(
    this: *mut c_void,
    adapter: u32,
    kind: i32,
    focus: HWND,
    flags: u32,
    parameters: *mut c_void,
    mode: *mut c_void,
    out: *mut *mut c_void,
) -> HRESULT {
    type Next = unsafe extern "system" fn(
        *mut c_void,
        u32,
        i32,
        HWND,
        u32,
        *mut c_void,
        *mut c_void,
        *mut *mut c_void,
    ) -> HRESULT;
    let next: Next = original(&CREATE_DEVICE_EX);
    let result = next(this, adapter, kind, focus, flags, parameters, mode, out);
    if result.is_ok() && !out.is_null() {
        hook_device(*out);
    }
    result
}

/// A device present shows its implicit swapchain.
unsafe fn capture_device(this: *mut c_void, window: HWND) {
    if let Some(device) = IDirect3DDevice9::from_raw_borrowed(&this) {
        if let Ok(chain) = device.GetSwapChain(0) {
            let _ = capture(&chain, window);
        }
    }
}

unsafe extern "system" fn present(
    this: *mut c_void,
    source: *const c_void,
    destination: *const c_void,
    window: HWND,
    dirty: *const c_void,
) -> HRESULT {
    capture_device(this, window);
    type Next = unsafe extern "system" fn(
        *mut c_void,
        *const c_void,
        *const c_void,
        HWND,
        *const c_void,
    ) -> HRESULT;
    let next: Next = original(&PRESENT);
    next(this, source, destination, window, dirty)
}

unsafe extern "system" fn present_ex(
    this: *mut c_void,
    source: *const c_void,
    destination: *const c_void,
    window: HWND,
    dirty: *const c_void,
    flags: u32,
) -> HRESULT {
    capture_device(this, window);
    type Next = unsafe extern "system" fn(
        *mut c_void,
        *const c_void,
        *const c_void,
        HWND,
        *const c_void,
        u32,
    ) -> HRESULT;
    let next: Next = original(&PRESENT_EX);
    next(this, source, destination, window, dirty, flags)
}

unsafe extern "system" fn swapchain_present(
    this: *mut c_void,
    source: *const c_void,
    destination: *const c_void,
    window: HWND,
    dirty: *const c_void,
    flags: u32,
) -> HRESULT {
    if let Some(chain) = IDirect3DSwapChain9::from_raw_borrowed(&this) {
        let _ = capture(chain, window);
    }
    type Next = unsafe extern "system" fn(
        *mut c_void,
        *const c_void,
        *const c_void,
        HWND,
        *const c_void,
        u32,
    ) -> HRESULT;
    let next: Next = original(&SWAPCHAIN_PRESENT);
    next(this, source, destination, window, dirty, flags)
}

fn pixel_format(format: D3DFORMAT) -> Option<u32> {
    match format {
        D3DFMT_A8R8G8B8 | D3DFMT_X8R8G8B8 => Some(hook::PIXEL_BGRA8),
        D3DFMT_A8B8G8R8 | D3DFMT_X8B8G8R8 => Some(hook::PIXEL_RGBA8),
        D3DFMT_A2B10G10R10 => Some(hook::PIXEL_RGB10A2),
        _ => None,
    }
}

/// `target` is the present's window override; null means the swapchain's own.
unsafe fn capture(chain: &IDirect3DSwapChain9, target: HWND) -> windows::core::Result<()> {
    let device = chain.GetDevice()?;
    let mut window = target;
    if window.is_invalid() {
        let mut parameters = D3DPRESENT_PARAMETERS::default();
        chain.GetPresentParameters(&mut parameters)?;
        window = parameters.hDeviceWindow;
    }
    if window.is_invalid() {
        let mut creation = D3DDEVICE_CREATION_PARAMETERS::default();
        device.GetCreationParameters(&mut creation)?;
        window = creation.hFocusWindow;
    }
    let mut back = chain.GetBackBuffer(0, D3DBACKBUFFER_TYPE_MONO)?;
    let mut desc = D3DSURFACE_DESC::default();
    back.GetDesc(&mut desc)?;
    let Some(format) = pixel_format(desc.Format) else {
        return Ok(());
    };
    if desc.MultiSampleType != D3DMULTISAMPLE_NONE {
        let mut resolved = None;
        device.CreateRenderTarget(
            desc.Width,
            desc.Height,
            desc.Format,
            D3DMULTISAMPLE_NONE,
            0,
            false,
            &mut resolved,
            std::ptr::null_mut(),
        )?;
        let Some(resolved) = resolved else { return Ok(()) };
        device.StretchRect(&back, std::ptr::null(), &resolved, std::ptr::null(), D3DTEXF_NONE)?;
        back = resolved;
    }
    let mut staging = None;
    device.CreateOffscreenPlainSurface(
        desc.Width,
        desc.Height,
        desc.Format,
        D3DPOOL_SYSTEMMEM,
        &mut staging,
        std::ptr::null_mut(),
    )?;
    let Some(staging) = staging else { return Ok(()) };
    device.GetRenderTargetData(&back, &staging)?;
    let mut locked = D3DLOCKED_RECT::default();
    staging.LockRect(&mut locked, std::ptr::null(), D3DLOCK_READONLY as u32)?;
    super::publish(window.0 as usize, desc.Width, desc.Height, format, hook::API_D3D9, |out| {
        super::unpack(locked.pBits.cast(), locked.Pitch as usize, out, desc.Width as usize * 4)
    });
    staging.UnlockRect()
}
