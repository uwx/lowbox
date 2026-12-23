//! DXGI: copy the back buffer of D3D11 and D3D12 swapchains in `Present`.

use std::ffi::c_void;
use std::sync::atomic::AtomicPtr;
use std::sync::Mutex;

use lowbox_proto::hook;
use windows::core::{Interface, IUnknown, GUID, HRESULT};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Direct3D12::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use super::{detour, export, lock, method, original, unpack};

/// Longest wait for a D3D12 copy before the frame is given up.
const COPY_TIMEOUT_MS: u32 = 2000;

type Slot = AtomicPtr<c_void>;
const EMPTY: Slot = AtomicPtr::new(std::ptr::null_mut());
static FACTORY: Slot = EMPTY;
static FACTORY1: Slot = EMPTY;
static FACTORY2: Slot = EMPTY;
static CREATE_DEVICE: Slot = EMPTY;
static CREATE_DEVICE_AND_SWAPCHAIN: Slot = EMPTY;
static CREATE_SWAPCHAIN: Slot = EMPTY;
static CREATE_SWAPCHAIN_FOR_HWND: Slot = EMPTY;
static PRESENT: Slot = EMPTY;
static PRESENT1: Slot = EMPTY;

/// D3D12 copy objects, one per swapchain. The command queue is only known when
/// the swapchain is created.
struct D3d12 {
    swapchain: usize,
    queue: ID3D12CommandQueue,
    copy: Option<Copy12>,
}

struct Copy12 {
    allocator: ID3D12CommandAllocator,
    list: ID3D12GraphicsCommandList,
    fence: ID3D12Fence,
    event: HANDLE,
    value: u64,
    readback: Option<(ID3D12Resource, u64)>,
}

// D3D12 objects are free threaded and only used under the SWAPCHAINS lock.
unsafe impl Send for D3d12 {}

static SWAPCHAINS: Mutex<Vec<D3d12>> = Mutex::new(Vec::new());

pub unsafe fn install_factory(module: windows_sys::Win32::Foundation::HANDLE) {
    detour(&FACTORY, export(module, b"CreateDXGIFactory\0"), create_factory as *const c_void);
    detour(&FACTORY1, export(module, b"CreateDXGIFactory1\0"), create_factory1 as *const c_void);
    detour(&FACTORY2, export(module, b"CreateDXGIFactory2\0"), create_factory2 as *const c_void);
}

/// D3D11 programs may reach the factory through their device, without any
/// `CreateDXGIFactory` call, so device creation is watched as well.
pub unsafe fn install_d3d11(module: windows_sys::Win32::Foundation::HANDLE) {
    detour(&CREATE_DEVICE, export(module, b"D3D11CreateDevice\0"), create_device as *const c_void);
    detour(
        &CREATE_DEVICE_AND_SWAPCHAIN,
        export(module, b"D3D11CreateDeviceAndSwapChain\0"),
        create_device_and_swapchain as *const c_void,
    );
}

unsafe fn hook_factory(factory: *mut c_void) {
    let Some(unknown) = IUnknown::from_raw_borrowed(&factory) else {
        return;
    };
    if let Ok(f) = unknown.cast::<IDXGIFactory>() {
        detour(&CREATE_SWAPCHAIN, method(f.as_raw(), 10), create_swapchain as *const c_void);
    }
    if let Ok(f) = unknown.cast::<IDXGIFactory2>() {
        detour(
            &CREATE_SWAPCHAIN_FOR_HWND,
            method(f.as_raw(), 15),
            create_swapchain_for_hwnd as *const c_void,
        );
    }
}

type CreateFactory = unsafe extern "system" fn(*const GUID, *mut *mut c_void) -> HRESULT;

unsafe fn created_factory(result: HRESULT, out: *mut *mut c_void) -> HRESULT {
    if result.is_ok() && !out.is_null() {
        hook_factory(*out);
    }
    result
}

unsafe extern "system" fn create_factory(iid: *const GUID, out: *mut *mut c_void) -> HRESULT {
    let next: CreateFactory = original(&FACTORY);
    created_factory(next(iid, out), out)
}

unsafe extern "system" fn create_factory1(iid: *const GUID, out: *mut *mut c_void) -> HRESULT {
    let next: CreateFactory = original(&FACTORY1);
    created_factory(next(iid, out), out)
}

unsafe extern "system" fn create_factory2(flags: u32, iid: *const GUID, out: *mut *mut c_void) -> HRESULT {
    let next: unsafe extern "system" fn(u32, *const GUID, *mut *mut c_void) -> HRESULT = original(&FACTORY2);
    created_factory(next(flags, iid, out), out)
}

unsafe fn hook_device(device: *mut *mut c_void) {
    if device.is_null() {
        return;
    }
    let Some(unknown) = IUnknown::from_raw_borrowed(&*device) else {
        return;
    };
    let factory = unknown
        .cast::<IDXGIDevice>()
        .and_then(|d| d.GetAdapter())
        .and_then(|a| a.GetParent::<IDXGIFactory>());
    if let Ok(factory) = factory {
        hook_factory(factory.as_raw());
    }
}

unsafe extern "system" fn create_device(
    adapter: *mut c_void,
    driver: i32,
    software: *mut c_void,
    flags: u32,
    levels: *const c_void,
    level_count: u32,
    sdk: u32,
    device: *mut *mut c_void,
    level: *mut c_void,
    context: *mut *mut c_void,
) -> HRESULT {
    type Next = unsafe extern "system" fn(
        *mut c_void,
        i32,
        *mut c_void,
        u32,
        *const c_void,
        u32,
        u32,
        *mut *mut c_void,
        *mut c_void,
        *mut *mut c_void,
    ) -> HRESULT;
    let next: Next = original(&CREATE_DEVICE);
    let result = next(adapter, driver, software, flags, levels, level_count, sdk, device, level, context);
    if result.is_ok() {
        hook_device(device);
    }
    result
}

unsafe extern "system" fn create_device_and_swapchain(
    adapter: *mut c_void,
    driver: i32,
    software: *mut c_void,
    flags: u32,
    levels: *const c_void,
    level_count: u32,
    sdk: u32,
    desc: *const c_void,
    swapchain: *mut *mut c_void,
    device: *mut *mut c_void,
    level: *mut c_void,
    context: *mut *mut c_void,
) -> HRESULT {
    type Next = unsafe extern "system" fn(
        *mut c_void,
        i32,
        *mut c_void,
        u32,
        *const c_void,
        u32,
        u32,
        *const c_void,
        *mut *mut c_void,
        *mut *mut c_void,
        *mut c_void,
        *mut *mut c_void,
    ) -> HRESULT;
    let next: Next = original(&CREATE_DEVICE_AND_SWAPCHAIN);
    let result = next(
        adapter, driver, software, flags, levels, level_count, sdk, desc, swapchain, device, level, context,
    );
    if result.is_ok() && !swapchain.is_null() {
        hook_swapchain(std::ptr::null_mut(), *swapchain);
    }
    result
}

unsafe fn hook_swapchain(device: *mut c_void, swapchain: *mut c_void) {
    let Some(unknown) = IUnknown::from_raw_borrowed(&swapchain) else {
        return;
    };
    detour(&PRESENT, method(swapchain, 8), present as *const c_void);
    if let Ok(chain) = unknown.cast::<IDXGISwapChain1>() {
        detour(&PRESENT1, method(chain.as_raw(), 22), present1 as *const c_void);
    }
    // For D3D12 the "device" of a swapchain is its command queue.
    let queue = IUnknown::from_raw_borrowed(&device).and_then(|d| d.cast::<ID3D12CommandQueue>().ok());
    let mut chains = lock(&SWAPCHAINS);
    chains.retain(|c| c.swapchain != swapchain as usize);
    if let Some(queue) = queue {
        chains.push(D3d12 {
            swapchain: swapchain as usize,
            queue,
            copy: None,
        });
    }
}

unsafe extern "system" fn create_swapchain(
    this: *mut c_void,
    device: *mut c_void,
    desc: *const c_void,
    out: *mut *mut c_void,
) -> HRESULT {
    let next: unsafe extern "system" fn(*mut c_void, *mut c_void, *const c_void, *mut *mut c_void) -> HRESULT =
        original(&CREATE_SWAPCHAIN);
    let result = next(this, device, desc, out);
    if result.is_ok() && !out.is_null() {
        hook_swapchain(device, *out);
    }
    result
}

unsafe extern "system" fn create_swapchain_for_hwnd(
    this: *mut c_void,
    device: *mut c_void,
    window: HWND,
    desc: *const c_void,
    fullscreen: *const c_void,
    output: *mut c_void,
    out: *mut *mut c_void,
) -> HRESULT {
    type Next = unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        HWND,
        *const c_void,
        *const c_void,
        *mut c_void,
        *mut *mut c_void,
    ) -> HRESULT;
    let next: Next = original(&CREATE_SWAPCHAIN_FOR_HWND);
    let result = next(this, device, window, desc, fullscreen, output, out);
    if result.is_ok() && !out.is_null() {
        hook_swapchain(device, *out);
    }
    result
}

unsafe extern "system" fn present(this: *mut c_void, interval: u32, flags: u32) -> HRESULT {
    capture(this, flags);
    let next: unsafe extern "system" fn(*mut c_void, u32, u32) -> HRESULT = original(&PRESENT);
    next(this, interval, flags)
}

unsafe extern "system" fn present1(
    this: *mut c_void,
    interval: u32,
    flags: u32,
    parameters: *const c_void,
) -> HRESULT {
    capture(this, flags);
    let next: unsafe extern "system" fn(*mut c_void, u32, u32, *const c_void) -> HRESULT = original(&PRESENT1);
    next(this, interval, flags, parameters)
}

fn pixel_format(format: DXGI_FORMAT) -> Option<u32> {
    match format {
        DXGI_FORMAT_R8G8B8A8_UNORM | DXGI_FORMAT_R8G8B8A8_UNORM_SRGB => Some(hook::PIXEL_RGBA8),
        DXGI_FORMAT_B8G8R8A8_UNORM
        | DXGI_FORMAT_B8G8R8A8_UNORM_SRGB
        | DXGI_FORMAT_B8G8R8X8_UNORM => Some(hook::PIXEL_BGRA8),
        DXGI_FORMAT_R10G10B10A2_UNORM => Some(hook::PIXEL_RGB10A2),
        _ => None,
    }
}

unsafe fn capture(this: *mut c_void, flags: u32) {
    // A test present shows nothing.
    if flags & DXGI_PRESENT_TEST.0 != 0 {
        return;
    }
    let Some(chain) = IDXGISwapChain::from_raw_borrowed(&this) else {
        return;
    };
    let Ok(desc) = chain.GetDesc() else {
        return;
    };
    if desc.OutputWindow.is_invalid() {
        return;
    }
    let Some(format) = pixel_format(desc.BufferDesc.Format) else {
        return;
    };
    let window = desc.OutputWindow.0 as usize;
    if let Ok(device) = chain.GetDevice::<ID3D11Device>() {
        let _ = capture11(chain, &device, window, format);
        return;
    }
    let mut chains = lock(&SWAPCHAINS);
    if let Some(entry) = chains.iter_mut().find(|c| c.swapchain == this as usize) {
        let _ = capture12(chain, entry, window, format);
    }
}

unsafe fn capture11(
    chain: &IDXGISwapChain,
    device: &ID3D11Device,
    window: usize,
    format: u32,
) -> windows::core::Result<()> {
    let back: ID3D11Texture2D = chain.GetBuffer(0)?;
    let mut desc = D3D11_TEXTURE2D_DESC::default();
    back.GetDesc(&mut desc);
    let context = device.GetImmediateContext()?;
    let mut resolved = None;
    if desc.SampleDesc.Count > 1 {
        let single = D3D11_TEXTURE2D_DESC {
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: 0,
            MiscFlags: 0,
            ..desc
        };
        device.CreateTexture2D(&single, None, Some(&mut resolved))?;
        if let Some(texture) = &resolved {
            context.ResolveSubresource(texture, 0, &back, 0, desc.Format);
        }
    }
    let staging_desc = D3D11_TEXTURE2D_DESC {
        SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
        Usage: D3D11_USAGE_STAGING,
        BindFlags: 0,
        CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
        MiscFlags: 0,
        MipLevels: 1,
        ArraySize: 1,
        ..desc
    };
    let mut staging = None;
    device.CreateTexture2D(&staging_desc, None, Some(&mut staging))?;
    let Some(staging) = staging else { return Ok(()) };
    context.CopySubresourceRegion(&staging, 0, 0, 0, 0, resolved.as_ref().unwrap_or(&back), 0, None);
    let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
    context.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
    super::publish(window, desc.Width, desc.Height, format, hook::API_D3D11, |out| {
        unpack(mapped.pData.cast(), mapped.RowPitch as usize, out, desc.Width as usize * 4)
    });
    context.Unmap(&staging, 0);
    Ok(())
}

fn barrier(
    resource: &ID3D12Resource,
    before: D3D12_RESOURCE_STATES,
    after: D3D12_RESOURCE_STATES,
) -> D3D12_RESOURCE_BARRIER {
    D3D12_RESOURCE_BARRIER {
        Type: D3D12_RESOURCE_BARRIER_TYPE_TRANSITION,
        Flags: D3D12_RESOURCE_BARRIER_FLAG_NONE,
        Anonymous: D3D12_RESOURCE_BARRIER_0 {
            Transition: std::mem::ManuallyDrop::new(D3D12_RESOURCE_TRANSITION_BARRIER {
                // Borrowed: ManuallyDrop keeps the barrier from releasing it.
                pResource: unsafe { std::mem::transmute_copy(resource) },
                Subresource: 0,
                StateBefore: before,
                StateAfter: after,
            }),
        },
    }
}

unsafe fn capture12(
    chain: &IDXGISwapChain,
    entry: &mut D3d12,
    window: usize,
    format: u32,
) -> windows::core::Result<()> {
    let index = chain.cast::<IDXGISwapChain3>()?.GetCurrentBackBufferIndex();
    let back: ID3D12Resource = chain.GetBuffer(index)?;
    let desc = back.GetDesc();
    // A multisampled swapchain cannot use the flip model D3D12 requires.
    let mut device = None::<ID3D12Device>;
    back.GetDevice(&mut device)?;
    let Some(device) = device else { return Ok(()) };
    let mut footprint = D3D12_PLACED_SUBRESOURCE_FOOTPRINT::default();
    let mut size = 0;
    device.GetCopyableFootprints(&desc, 0, 1, 0, Some(&mut footprint), None, None, Some(&mut size));

    if entry.copy.is_none() {
        let allocator: ID3D12CommandAllocator = device.CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT)?;
        let list: ID3D12GraphicsCommandList =
            device.CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, &allocator, None)?;
        list.Close()?;
        entry.copy = Some(Copy12 {
            allocator,
            list,
            fence: device.CreateFence(0, D3D12_FENCE_FLAG_NONE)?,
            event: CreateEventW(None, false, false, None)?,
            value: 0,
            readback: None,
        });
    }
    let Some(copy) = entry.copy.as_mut() else { return Ok(()) };
    // A timed out copy may still be running; its allocator cannot be reset yet.
    if copy.fence.GetCompletedValue() < copy.value {
        return Ok(());
    }
    if copy.readback.as_ref().is_none_or(|(_, held)| *held < size) {
        let heap = D3D12_HEAP_PROPERTIES {
            Type: D3D12_HEAP_TYPE_READBACK,
            ..Default::default()
        };
        let buffer = D3D12_RESOURCE_DESC {
            Dimension: D3D12_RESOURCE_DIMENSION_BUFFER,
            Width: size,
            Height: 1,
            DepthOrArraySize: 1,
            MipLevels: 1,
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
            Layout: D3D12_TEXTURE_LAYOUT_ROW_MAJOR,
            ..Default::default()
        };
        let mut resource = None::<ID3D12Resource>;
        device.CreateCommittedResource(
            &heap,
            D3D12_HEAP_FLAG_NONE,
            &buffer,
            D3D12_RESOURCE_STATE_COPY_DEST,
            None,
            &mut resource,
        )?;
        copy.readback = resource.map(|r| (r, size));
    }
    let Some((readback, _)) = &copy.readback else { return Ok(()) };

    copy.allocator.Reset()?;
    copy.list.Reset(&copy.allocator, None)?;
    copy.list.ResourceBarrier(&[barrier(&back, D3D12_RESOURCE_STATE_PRESENT, D3D12_RESOURCE_STATE_COPY_SOURCE)]);
    let destination = D3D12_TEXTURE_COPY_LOCATION {
        pResource: std::mem::transmute_copy(readback),
        Type: D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT,
        Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 {
            PlacedFootprint: footprint,
        },
    };
    let source = D3D12_TEXTURE_COPY_LOCATION {
        pResource: std::mem::transmute_copy(&back),
        Type: D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX,
        Anonymous: D3D12_TEXTURE_COPY_LOCATION_0 { SubresourceIndex: 0 },
    };
    copy.list.CopyTextureRegion(&destination, 0, 0, 0, &source, None);
    copy.list.ResourceBarrier(&[barrier(&back, D3D12_RESOURCE_STATE_COPY_SOURCE, D3D12_RESOURCE_STATE_PRESENT)]);
    copy.list.Close()?;
    entry.queue.ExecuteCommandLists(&[Some(copy.list.cast()?)]);
    copy.value += 1;
    entry.queue.Signal(&copy.fence, copy.value)?;
    copy.fence.SetEventOnCompletion(copy.value, copy.event)?;
    WaitForSingleObject(copy.event, COPY_TIMEOUT_MS);
    if copy.fence.GetCompletedValue() < copy.value {
        return Ok(());
    }
    let mut mapped = std::ptr::null_mut();
    readback.Map(0, None, Some(&mut mapped))?;
    let width = desc.Width as u32;
    super::publish(window, width, desc.Height, format, hook::API_D3D12, |out| {
        unpack(
            mapped.cast::<u8>().add(footprint.Offset as usize),
            footprint.Footprint.RowPitch as usize,
            out,
            width as usize * 4,
        )
    });
    readback.Unmap(0, Some(&D3D12_RANGE { Begin: 0, End: 0 }));
    Ok(())
}

impl Drop for Copy12 {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.event) };
    }
}
