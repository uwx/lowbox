//! Sections the capture hook fills with each window's presented frames.
//!
//! The contents come from a sandboxed process, so every field is checked against
//! the size of the mapping before it is used.

use std::sync::atomic::{fence, Ordering};
use std::sync::{Mutex, MutexGuard};

use lowbox_proto::hook;
use windows_sys::Win32::Foundation::{CloseHandle, DuplicateHandle, HANDLE, HWND};
use windows_sys::Win32::System::Memory::{
    MapViewOfFile, UnmapViewOfFile, VirtualQuery, FILE_MAP_READ, MEMORY_BASIC_INFORMATION,
    MEMORY_MAPPED_VIEW_ADDRESS,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowThreadProcessId, IsWindow};

/// Sections kept per sandbox; further windows are not captured.
const MAX_SECTIONS: usize = 64;

struct Section {
    window: usize,
    view: *const u8,
    len: usize,
}

// The view is read-only and owned by this entry.
unsafe impl Send for Section {}

impl Drop for Section {
    fn drop(&mut self) {
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.view as *mut _,
            });
        }
    }
}

/// One window's latest presented frame, as top-down BGRA rows.
pub struct Frame {
    pub window: HWND,
    pub width: i32,
    pub height: i32,
    pub api: &'static str,
    pub bgra: Vec<u8>,
}

#[derive(Default)]
pub struct Frames(Mutex<Vec<Section>>);

impl Frames {
    fn sections(&self) -> MutexGuard<'_, Vec<Section>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Takes over the section a hooked process announced for one of its windows.
    pub fn add(&self, process: HANDLE, pid: u32, window: u64, handle: u64) {
        let window = window as usize;
        let mut owner = 0;
        unsafe { GetWindowThreadProcessId(window as HWND, &mut owner) };
        if owner != pid {
            return;
        }
        let Some(section) = (unsafe { map(process, window, handle as usize as HANDLE) }) else {
            tracing::warn!(pid, "cannot map a frame section");
            return;
        };
        let mut sections = self.sections();
        sections.retain(|s| s.window != window && unsafe { IsWindow(s.window as HWND) } != 0);
        if sections.len() < MAX_SECTIONS {
            sections.push(section);
        }
    }

    /// The latest complete frame of every window that is still open.
    pub fn snapshot(&self) -> Vec<Frame> {
        let mut sections = self.sections();
        sections.retain(|s| unsafe { IsWindow(s.window as HWND) } != 0);
        sections.iter().filter_map(read).collect()
    }
}

unsafe fn map(process: HANDLE, window: usize, handle: HANDLE) -> Option<Section> {
    let mut local: HANDLE = std::ptr::null_mut();
    if DuplicateHandle(process, handle, GetCurrentProcess(), &mut local, FILE_MAP_READ, 0, 0) == 0 {
        return None;
    }
    let view = MapViewOfFile(local, FILE_MAP_READ, 0, 0, 0).Value;
    CloseHandle(local);
    if view.is_null() {
        return None;
    }
    let mut info: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
    let queried = VirtualQuery(view, &mut info, std::mem::size_of::<MEMORY_BASIC_INFORMATION>());
    let section = Section {
        window,
        view: view.cast(),
        len: info.RegionSize,
    };
    (queried != 0 && section.len >= hook::FRAME_HEADER_LEN).then_some(section)
}

/// Copies a frame out, retrying while the writer is in the middle of one.
fn read(section: &Section) -> Option<Frame> {
    let word = |index: usize| unsafe { section.view.cast::<u32>().add(index).read_volatile() };
    for _ in 0..50 {
        let sequence = word(hook::FRAME_SEQUENCE);
        if sequence == 0 {
            return None;
        }
        if sequence % 2 == 0 {
            fence(Ordering::Acquire);
            let (width, height) = (word(hook::FRAME_WIDTH) as usize, word(hook::FRAME_HEIGHT) as usize);
            let (format, api) = (word(hook::FRAME_FORMAT), word(hook::FRAME_API));
            let bytes = width.checked_mul(height)?.checked_mul(4)?;
            if bytes == 0 || bytes > section.len - hook::FRAME_HEADER_LEN {
                return None;
            }
            let mut pixels = vec![0u8; bytes];
            unsafe {
                std::ptr::copy_nonoverlapping(
                    section.view.add(hook::FRAME_HEADER_LEN),
                    pixels.as_mut_ptr(),
                    bytes,
                );
            }
            fence(Ordering::Acquire);
            if word(hook::FRAME_SEQUENCE) == sequence {
                to_bgra(&mut pixels, format)?;
                return Some(Frame {
                    window: section.window as HWND,
                    width: width as i32,
                    height: height as i32,
                    api: match api {
                        hook::API_OPENGL => "opengl",
                        hook::API_D3D9 => "d3d9",
                        hook::API_D3D11 => "d3d11",
                        hook::API_D3D12 => "d3d12",
                        hook::API_VULKAN => "vulkan",
                        _ => return None,
                    },
                    bgra: pixels,
                });
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    None
}

fn to_bgra(pixels: &mut [u8], format: u32) -> Option<()> {
    match format {
        hook::PIXEL_BGRA8 => {}
        hook::PIXEL_RGBA8 => pixels.chunks_exact_mut(4).for_each(|p| p.swap(0, 2)),
        hook::PIXEL_RGB10A2 => pixels.chunks_exact_mut(4).for_each(|p| {
            let v = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
            p.copy_from_slice(&[(v >> 22) as u8, (v >> 12) as u8, (v >> 2) as u8, 255]);
        }),
        _ => return None,
    }
    Some(())
}
