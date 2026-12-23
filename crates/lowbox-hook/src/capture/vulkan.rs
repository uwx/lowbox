//! Vulkan: a layer that copies each swapchain image in `vkQueuePresentKHR`.
//!
//! The broker enables it through the loader's environment variables, with a
//! manifest naming this DLL. Outside a capturing sandbox it only passes calls on.

use std::ffi::{c_char, c_void, CStr};
use std::sync::Mutex;

use ash::vk::{self, Handle};
use lowbox_proto::hook;

use super::lock;

const COPY_TIMEOUT_NS: u64 = 2_000_000_000;
const INSTANCE_LINK: i32 = 47;
const DEVICE_LINK: i32 = 48;
const LINK_INFO: i32 = 0;
const LOADER_DATA_CALLBACK: i32 = 1;

#[repr(C)]
pub struct NegotiateInterface {
    kind: i32,
    next: *mut c_void,
    version: u32,
    get_instance_proc_addr: Option<vk::PFN_vkGetInstanceProcAddr>,
    get_device_proc_addr: Option<vk::PFN_vkGetDeviceProcAddr>,
    get_physical_device_proc_addr: *const c_void,
}

/// `VkLayerInstanceCreateInfo` and `VkLayerDeviceCreateInfo`.
#[repr(C)]
struct LayerCreateInfo {
    kind: i32,
    next: *const c_void,
    function: i32,
    /// The layer link, or the loader data callback, depending on `function`.
    data: *const c_void,
}

#[repr(C)]
struct InstanceLink {
    next: *const InstanceLink,
    get_instance_proc_addr: vk::PFN_vkGetInstanceProcAddr,
    get_physical_device_proc_addr: *const c_void,
}

#[repr(C)]
struct DeviceLink {
    next: *const DeviceLink,
    get_instance_proc_addr: vk::PFN_vkGetInstanceProcAddr,
    get_device_proc_addr: vk::PFN_vkGetDeviceProcAddr,
}

type SetLoaderData = unsafe extern "system" fn(vk::Device, *mut c_void) -> vk::Result;

struct Instance {
    key: usize,
    handle: vk::Instance,
    next: vk::PFN_vkGetInstanceProcAddr,
}

struct Device {
    key: usize,
    api: ash::Device,
    next: vk::PFN_vkGetDeviceProcAddr,
    set_loader_data: SetLoaderData,
    memory: vk::PhysicalDeviceMemoryProperties,
    /// (queue, family)
    queues: Vec<(u64, u32)>,
    copies: Vec<Copier>,
    /// A copy did not finish; its objects cannot be reused.
    broken: bool,
}

struct Copier {
    family: u32,
    command: vk::CommandBuffer,
    fence: vk::Fence,
    buffer: vk::Buffer,
    memory: vk::DeviceMemory,
    size: u64,
}

struct Swapchain {
    handle: u64,
    window: usize,
    extent: vk::Extent2D,
    format: u32,
    images: Vec<vk::Image>,
}

struct State {
    instances: Vec<Instance>,
    devices: Vec<Device>,
    /// (surface, window)
    surfaces: Vec<(u64, usize)>,
    swapchains: Vec<Swapchain>,
}

static STATE: Mutex<State> = Mutex::new(State {
    instances: Vec::new(),
    devices: Vec::new(),
    surfaces: Vec::new(),
    swapchains: Vec::new(),
});

/// The loader's dispatch pointer, shared by an object and its children.
unsafe fn key<T: Handle + Copy>(handle: T) -> usize {
    *(handle.as_raw() as *const usize)
}

unsafe fn cast<F>(f: vk::PFN_vkVoidFunction) -> Option<F> {
    f.map(|f| std::mem::transmute_copy(&f))
}

unsafe fn instance_next(dispatch: usize) -> Option<(vk::Instance, vk::PFN_vkGetInstanceProcAddr)> {
    lock(&STATE).instances.iter().find(|i| i.key == dispatch).map(|i| (i.handle, i.next))
}

unsafe fn instance_function<F>(dispatch: usize, name: &CStr) -> Option<F> {
    let (instance, next) = instance_next(dispatch)?;
    cast(next(instance, name.as_ptr()))
}

unsafe fn device_function<F>(device: vk::Device, name: &CStr) -> Option<F> {
    let dispatch = key(device);
    let next = lock(&STATE).devices.iter().find(|d| d.key == dispatch)?.next;
    cast(next(device, name.as_ptr()))
}

/// The entry for `function` in the loader's chain of create info structures.
unsafe fn chain_entry(mut entry: *const c_void, kind: i32, function: i32) -> Option<*mut LayerCreateInfo> {
    while !entry.is_null() {
        let info = entry as *mut LayerCreateInfo;
        if (*info).kind == kind && (*info).function == function {
            return Some(info);
        }
        entry = (*info).next;
    }
    None
}

#[no_mangle]
pub unsafe extern "system" fn vkNegotiateLoaderLayerInterfaceVersion(
    interface: *mut NegotiateInterface,
) -> vk::Result {
    if interface.is_null() || (*interface).version < 2 {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    }
    (*interface).version = 2;
    (*interface).get_instance_proc_addr = Some(get_instance_proc_addr);
    (*interface).get_device_proc_addr = Some(get_device_proc_addr);
    (*interface).get_physical_device_proc_addr = std::ptr::null();
    vk::Result::SUCCESS
}

macro_rules! void {
    ($f:expr) => {
        Some(std::mem::transmute::<*const (), unsafe extern "system" fn()>($f as *const ()))
    };
}

unsafe fn device_intercept(name: &[u8]) -> vk::PFN_vkVoidFunction {
    match name {
        b"vkGetDeviceProcAddr" => void!(get_device_proc_addr),
        b"vkDestroyDevice" => void!(destroy_device),
        b"vkGetDeviceQueue" => void!(get_device_queue),
        b"vkGetDeviceQueue2" => void!(get_device_queue2),
        b"vkCreateSwapchainKHR" => void!(create_swapchain),
        b"vkDestroySwapchainKHR" => void!(destroy_swapchain),
        b"vkQueuePresentKHR" => void!(queue_present),
        _ => None,
    }
}

unsafe extern "system" fn get_instance_proc_addr(
    instance: vk::Instance,
    name: *const c_char,
) -> vk::PFN_vkVoidFunction {
    let bytes = CStr::from_ptr(name).to_bytes();
    match bytes {
        b"vkGetInstanceProcAddr" => return void!(get_instance_proc_addr),
        b"vkCreateInstance" => return void!(create_instance),
        b"vkCreateDevice" => return void!(create_device),
        _ => {}
    }
    if instance == vk::Instance::null() {
        return None;
    }
    let next = instance_next(key(instance))?.1;
    let real = next(instance, name);
    // Only stand in for functions the chain below actually provides.
    real?;
    match bytes {
        b"vkDestroyInstance" => void!(destroy_instance),
        b"vkCreateWin32SurfaceKHR" => void!(create_surface),
        _ => device_intercept(bytes).or(real),
    }
}

unsafe extern "system" fn get_device_proc_addr(
    device: vk::Device,
    name: *const c_char,
) -> vk::PFN_vkVoidFunction {
    let real = device_function_pointer(device, name);
    real?;
    device_intercept(CStr::from_ptr(name).to_bytes()).or(real)
}

unsafe fn device_function_pointer(device: vk::Device, name: *const c_char) -> vk::PFN_vkVoidFunction {
    let dispatch = key(device);
    let next = lock(&STATE).devices.iter().find(|d| d.key == dispatch)?.next;
    next(device, name)
}

unsafe extern "system" fn create_instance(
    info: *const vk::InstanceCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    instance: *mut vk::Instance,
) -> vk::Result {
    let Some(chain) = chain_entry((*info).p_next, INSTANCE_LINK, LINK_INFO) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let link = (*chain).data as *const InstanceLink;
    let next = (*link).get_instance_proc_addr;
    (*chain).data = (*link).next.cast();
    let Some(create) =
        cast::<vk::PFN_vkCreateInstance>(next(vk::Instance::null(), c"vkCreateInstance".as_ptr()))
    else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let result = create(info, allocator, instance);
    if result == vk::Result::SUCCESS {
        lock(&STATE).instances.push(Instance {
            key: key(*instance),
            handle: *instance,
            next,
        });
    }
    result
}

unsafe extern "system" fn destroy_instance(
    instance: vk::Instance,
    allocator: *const vk::AllocationCallbacks<'_>,
) {
    if instance == vk::Instance::null() {
        return;
    }
    let dispatch = key(instance);
    let destroy = instance_function::<vk::PFN_vkDestroyInstance>(dispatch, c"vkDestroyInstance");
    lock(&STATE).instances.retain(|i| i.key != dispatch);
    if let Some(destroy) = destroy {
        destroy(instance, allocator);
    }
}

unsafe extern "system" fn create_surface(
    instance: vk::Instance,
    info: *const vk::Win32SurfaceCreateInfoKHR<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    surface: *mut vk::SurfaceKHR,
) -> vk::Result {
    let Some(create) = instance_function::<vk::PFN_vkCreateWin32SurfaceKHR>(key(instance), c"vkCreateWin32SurfaceKHR")
    else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let result = create(instance, info, allocator, surface);
    if result == vk::Result::SUCCESS {
        let mut state = lock(&STATE);
        let raw = (*surface).as_raw();
        state.surfaces.retain(|(s, _)| *s != raw);
        state.surfaces.push((raw, (*info).hwnd as usize));
    }
    result
}

unsafe extern "system" fn create_device(
    physical: vk::PhysicalDevice,
    info: *const vk::DeviceCreateInfo<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    device: *mut vk::Device,
) -> vk::Result {
    let chain = chain_entry((*info).p_next, DEVICE_LINK, LINK_INFO);
    let callback = chain_entry((*info).p_next, DEVICE_LINK, LOADER_DATA_CALLBACK);
    let (Some(chain), Some(callback)) = (chain, callback) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let set_loader_data: SetLoaderData = std::mem::transmute((*callback).data);
    let link = (*chain).data as *const DeviceLink;
    let next_instance = (*link).get_instance_proc_addr;
    let next = (*link).get_device_proc_addr;
    (*chain).data = (*link).next.cast();
    let Some((instance, _)) = instance_next(key(physical)) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let create = cast::<vk::PFN_vkCreateDevice>(next_instance(instance, c"vkCreateDevice".as_ptr()));
    let memory_properties = cast::<vk::PFN_vkGetPhysicalDeviceMemoryProperties>(next_instance(
        instance,
        c"vkGetPhysicalDeviceMemoryProperties".as_ptr(),
    ));
    let (Some(create), Some(memory_properties)) = (create, memory_properties) else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let result = create(physical, info, allocator, device);
    if result != vk::Result::SUCCESS {
        return result;
    }
    let handle = *device;
    let mut memory = vk::PhysicalDeviceMemoryProperties::default();
    memory_properties(physical, &mut memory);
    let api = ash::Device::load_with(
        |name| next(handle, name.as_ptr()).map_or(std::ptr::null(), |f| f as *const c_void),
        handle,
    );
    lock(&STATE).devices.push(Device {
        key: key(handle),
        api,
        next,
        set_loader_data,
        memory,
        queues: Vec::new(),
        copies: Vec::new(),
        broken: false,
    });
    result
}

unsafe extern "system" fn destroy_device(device: vk::Device, allocator: *const vk::AllocationCallbacks<'_>) {
    if device == vk::Device::null() {
        return;
    }
    let destroy = device_function::<vk::PFN_vkDestroyDevice>(device, c"vkDestroyDevice");
    let dispatch = key(device);
    let removed = {
        let mut state = lock(&STATE);
        let index = state.devices.iter().position(|d| d.key == dispatch);
        index.map(|i| state.devices.swap_remove(i))
    };
    if let Some(d) = removed {
        for copy in &d.copies {
            d.api.destroy_fence(copy.fence, None);
            d.api.destroy_buffer(copy.buffer, None);
            d.api.free_memory(copy.memory, None);
        }
        // Command pools are destroyed with their buffers below.
        for copy in d.copies {
            drop_pool(&d.api, copy.family);
        }
    }
    if let Some(destroy) = destroy {
        destroy(device, allocator);
    }
}

unsafe fn remember_queue(device: vk::Device, queue: vk::Queue, family: u32) {
    if queue == vk::Queue::null() {
        return;
    }
    let dispatch = key(device);
    let mut state = lock(&STATE);
    if let Some(d) = state.devices.iter_mut().find(|d| d.key == dispatch) {
        if !d.queues.iter().any(|(q, _)| *q == queue.as_raw()) {
            d.queues.push((queue.as_raw(), family));
        }
    }
}

unsafe extern "system" fn get_device_queue(device: vk::Device, family: u32, index: u32, queue: *mut vk::Queue) {
    if let Some(next) = device_function::<vk::PFN_vkGetDeviceQueue>(device, c"vkGetDeviceQueue") {
        next(device, family, index, queue);
        remember_queue(device, *queue, family);
    }
}

unsafe extern "system" fn get_device_queue2(
    device: vk::Device,
    info: *const vk::DeviceQueueInfo2<'_>,
    queue: *mut vk::Queue,
) {
    if let Some(next) = device_function::<vk::PFN_vkGetDeviceQueue2>(device, c"vkGetDeviceQueue2") {
        next(device, info, queue);
        remember_queue(device, *queue, (*info).queue_family_index);
    }
}

fn pixel_format(format: vk::Format) -> Option<u32> {
    match format {
        vk::Format::R8G8B8A8_UNORM | vk::Format::R8G8B8A8_SRGB => Some(hook::PIXEL_RGBA8),
        vk::Format::B8G8R8A8_UNORM | vk::Format::B8G8R8A8_SRGB => Some(hook::PIXEL_BGRA8),
        vk::Format::A2B10G10R10_UNORM_PACK32 => Some(hook::PIXEL_RGB10A2),
        _ => None,
    }
}

unsafe extern "system" fn create_swapchain(
    device: vk::Device,
    info: *const vk::SwapchainCreateInfoKHR<'_>,
    allocator: *const vk::AllocationCallbacks<'_>,
    swapchain: *mut vk::SwapchainKHR,
) -> vk::Result {
    let Some(create) = device_function::<vk::PFN_vkCreateSwapchainKHR>(device, c"vkCreateSwapchainKHR") else {
        return vk::Result::ERROR_INITIALIZATION_FAILED;
    };
    let window = lock(&STATE)
        .surfaces
        .iter()
        .find(|(s, _)| *s == (*info).surface.as_raw())
        .map(|(_, w)| *w);
    let format = pixel_format((*info).image_format);
    let (Some(window), Some(format), true) = (window, format, crate::capturing()) else {
        return create(device, info, allocator, swapchain);
    };
    let mut readable = *info;
    readable.image_usage |= vk::ImageUsageFlags::TRANSFER_SRC;
    let result = create(device, &readable, allocator, swapchain);
    if result != vk::Result::SUCCESS {
        return create(device, info, allocator, swapchain);
    }
    let Some(get_images) =
        device_function::<vk::PFN_vkGetSwapchainImagesKHR>(device, c"vkGetSwapchainImagesKHR")
    else {
        return result;
    };
    let mut count = 0;
    let _ = get_images(device, *swapchain, &mut count, std::ptr::null_mut());
    let mut images = vec![vk::Image::null(); count as usize];
    if get_images(device, *swapchain, &mut count, images.as_mut_ptr()) == vk::Result::SUCCESS {
        lock(&STATE).swapchains.push(Swapchain {
            handle: (*swapchain).as_raw(),
            window,
            extent: (*info).image_extent,
            format,
            images,
        });
    }
    result
}

unsafe extern "system" fn destroy_swapchain(
    device: vk::Device,
    swapchain: vk::SwapchainKHR,
    allocator: *const vk::AllocationCallbacks<'_>,
) {
    lock(&STATE).swapchains.retain(|s| s.handle != swapchain.as_raw());
    if let Some(destroy) = device_function::<vk::PFN_vkDestroySwapchainKHR>(device, c"vkDestroySwapchainKHR") {
        destroy(device, swapchain, allocator);
    }
}

unsafe extern "system" fn queue_present(queue: vk::Queue, info: *const vk::PresentInfoKHR<'_>) -> vk::Result {
    let dispatch = key(queue);
    let mut adjusted = *info;
    let next = {
        let mut state = lock(&STATE);
        let State { devices, swapchains, .. } = &mut *state;
        let Some(device) = devices.iter_mut().find(|d| d.key == dispatch) else {
            return vk::Result::ERROR_DEVICE_LOST;
        };
        let count = (*info).swapchain_count as usize;
        for i in 0..count {
            let handle = (*(*info).p_swapchains.add(i)).as_raw();
            let index = *(*info).p_image_indices.add(i) as usize;
            let Some(chain) = swapchains.iter().find(|s| s.handle == handle) else {
                continue;
            };
            let Some(image) = chain.images.get(index) else {
                continue;
            };
            let waits = std::slice::from_raw_parts(
                if adjusted.wait_semaphore_count == 0 {
                    std::ptr::NonNull::dangling().as_ptr()
                } else {
                    adjusted.p_wait_semaphores
                },
                adjusted.wait_semaphore_count as usize,
            );
            // Once a copy has waited for the rendering, the present need not.
            if copy_image(device, queue, chain, *image, waits) {
                adjusted.wait_semaphore_count = 0;
            }
        }
        let next = device.next;
        let handle = device.api.handle();
        cast::<vk::PFN_vkQueuePresentKHR>(next(handle, c"vkQueuePresentKHR".as_ptr()))
    };
    match next {
        Some(present) => present(queue, &adjusted),
        None => vk::Result::ERROR_DEVICE_LOST,
    }
}

/// Copies `image` to host memory and publishes it. Returns whether `waits` were
/// consumed.
unsafe fn copy_image(
    device: &mut Device,
    queue: vk::Queue,
    chain: &Swapchain,
    image: vk::Image,
    waits: &[vk::Semaphore],
) -> bool {
    if device.broken {
        return false;
    }
    let Some(family) = device.queues.iter().find(|(q, _)| *q == queue.as_raw()).map(|(_, f)| *f) else {
        return false;
    };
    let size = chain.extent.width as u64 * chain.extent.height as u64 * 4;
    let Some(index) = copier(device, family, size) else {
        return false;
    };
    let api = &device.api;
    let copy = &device.copies[index];
    let range = vk::ImageSubresourceRange {
        aspect_mask: vk::ImageAspectFlags::COLOR,
        base_mip_level: 0,
        level_count: 1,
        base_array_layer: 0,
        layer_count: 1,
    };
    let barrier = |from, to| {
        vk::ImageMemoryBarrier::default()
            .src_access_mask(vk::AccessFlags::MEMORY_WRITE)
            .dst_access_mask(vk::AccessFlags::MEMORY_READ)
            .old_layout(from)
            .new_layout(to)
            .src_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .dst_queue_family_index(vk::QUEUE_FAMILY_IGNORED)
            .image(image)
            .subresource_range(range)
    };
    let begin = vk::CommandBufferBeginInfo::default().flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT);
    if api.begin_command_buffer(copy.command, &begin).is_err() {
        return false;
    }
    api.cmd_pipeline_barrier(
        copy.command,
        vk::PipelineStageFlags::ALL_COMMANDS,
        vk::PipelineStageFlags::ALL_COMMANDS,
        vk::DependencyFlags::empty(),
        &[],
        &[],
        &[barrier(vk::ImageLayout::PRESENT_SRC_KHR, vk::ImageLayout::TRANSFER_SRC_OPTIMAL)],
    );
    let region = vk::BufferImageCopy::default()
        .image_subresource(vk::ImageSubresourceLayers {
            aspect_mask: vk::ImageAspectFlags::COLOR,
            mip_level: 0,
            base_array_layer: 0,
            layer_count: 1,
        })
        .image_extent(vk::Extent3D {
            width: chain.extent.width,
            height: chain.extent.height,
            depth: 1,
        });
    api.cmd_copy_image_to_buffer(
        copy.command,
        image,
        vk::ImageLayout::TRANSFER_SRC_OPTIMAL,
        copy.buffer,
        &[region],
    );
    api.cmd_pipeline_barrier(
        copy.command,
        vk::PipelineStageFlags::ALL_COMMANDS,
        vk::PipelineStageFlags::ALL_COMMANDS,
        vk::DependencyFlags::empty(),
        &[],
        &[],
        &[barrier(vk::ImageLayout::TRANSFER_SRC_OPTIMAL, vk::ImageLayout::PRESENT_SRC_KHR)],
    );
    let commands = [copy.command];
    let stages = vec![vk::PipelineStageFlags::ALL_COMMANDS; waits.len()];
    let submit = vk::SubmitInfo::default()
        .wait_semaphores(waits)
        .wait_dst_stage_mask(&stages)
        .command_buffers(&commands);
    if api.end_command_buffer(copy.command).is_err()
        || api.reset_fences(&[copy.fence]).is_err()
        || api.queue_submit(queue, &[submit], copy.fence).is_err()
    {
        return false;
    }
    if api.wait_for_fences(&[copy.fence], true, COPY_TIMEOUT_NS).is_err() {
        device.broken = true;
        return true;
    }
    if let Ok(mapped) = api.map_memory(copy.memory, 0, size, vk::MemoryMapFlags::empty()) {
        super::publish(
            chain.window,
            chain.extent.width,
            chain.extent.height,
            chain.format,
            hook::API_VULKAN,
            |out| std::ptr::copy_nonoverlapping(mapped.cast::<u8>(), out.as_mut_ptr(), out.len()),
        );
        api.unmap_memory(copy.memory);
    }
    true
}

/// (device, family, pool) for the copy command buffers.
static POOLS: Mutex<Vec<(u64, u32, vk::CommandPool)>> = Mutex::new(Vec::new());

unsafe fn drop_pool(api: &ash::Device, family: u32) {
    let device = api.handle().as_raw();
    lock(&POOLS).retain(|&(d, f, pool)| {
        let matches = d == device && f == family;
        if matches {
            api.destroy_command_pool(pool, None);
        }
        !matches
    });
}

/// Index of the copy objects for a queue family, with room for `size` bytes.
unsafe fn copier(device: &mut Device, family: u32, size: u64) -> Option<usize> {
    let api = &device.api;
    if let Some(i) = device.copies.iter().position(|c| c.family == family) {
        if device.copies[i].size < size {
            let (buffer, memory) = host_buffer(api, &device.memory, size)?;
            let copy = &mut device.copies[i];
            api.destroy_buffer(copy.buffer, None);
            api.free_memory(copy.memory, None);
            (copy.buffer, copy.memory, copy.size) = (buffer, memory, size);
        }
        return Some(i);
    }
    let pool_info = vk::CommandPoolCreateInfo::default()
        .flags(vk::CommandPoolCreateFlags::RESET_COMMAND_BUFFER)
        .queue_family_index(family);
    let pool = api.create_command_pool(&pool_info, None).ok()?;
    lock(&POOLS).push((api.handle().as_raw(), family, pool));
    let allocate = vk::CommandBufferAllocateInfo::default()
        .command_pool(pool)
        .command_buffer_count(1);
    let command = api.allocate_command_buffers(&allocate).ok()?[0];
    // Objects a layer creates need the loader's dispatch table filled in.
    if (device.set_loader_data)(api.handle(), command.as_raw() as *mut c_void) != vk::Result::SUCCESS {
        return None;
    }
    let fence = api.create_fence(&vk::FenceCreateInfo::default(), None).ok()?;
    let (buffer, memory) = host_buffer(api, &device.memory, size)?;
    device.copies.push(Copier {
        family,
        command,
        fence,
        buffer,
        memory,
        size,
    });
    Some(device.copies.len() - 1)
}

unsafe fn host_buffer(
    api: &ash::Device,
    properties: &vk::PhysicalDeviceMemoryProperties,
    size: u64,
) -> Option<(vk::Buffer, vk::DeviceMemory)> {
    let info = vk::BufferCreateInfo::default()
        .size(size)
        .usage(vk::BufferUsageFlags::TRANSFER_DST);
    let buffer = api.create_buffer(&info, None).ok()?;
    let needs = api.get_buffer_memory_requirements(buffer);
    let visible = vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT;
    let types = &properties.memory_types[..properties.memory_type_count as usize];
    let find = |flags: vk::MemoryPropertyFlags| {
        types
            .iter()
            .enumerate()
            .find(|(i, t)| needs.memory_type_bits & (1 << i) != 0 && t.property_flags.contains(flags))
            .map(|(i, _)| i as u32)
    };
    // Cached memory reads back far faster.
    let memory_type = find(visible | vk::MemoryPropertyFlags::HOST_CACHED).or_else(|| find(visible));
    let memory = memory_type.and_then(|index| {
        let allocate = vk::MemoryAllocateInfo::default()
            .allocation_size(needs.size)
            .memory_type_index(index);
        api.allocate_memory(&allocate, None).ok()
    });
    match memory {
        Some(memory) if api.bind_buffer_memory(buffer, memory, 0).is_ok() => Some((buffer, memory)),
        other => {
            api.destroy_buffer(buffer, None);
            if let Some(memory) = other {
                api.free_memory(memory, None);
            }
            None
        }
    }
}
