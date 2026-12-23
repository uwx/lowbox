//! Screen capture and input for sandboxed GUI programs on an own-session host.
//!
//! Sandboxed processes cannot inject input or move the cursor themselves, so the
//! broker inside the session does it for them. Input is delivered only to windows
//! owned by the sandbox's job: the session also holds the unsandboxed agent user,
//! which a free-roaming mouse and keyboard could drive.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use lowbox_proto::rpc::*;
use windows_sys::Win32::Foundation::{CloseHandle, HWND, LPARAM, POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GdiFlush, ScreenToClient,
    ClientToScreen,
    SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
    SRCCOPY,
};
use windows_sys::Win32::Storage::Xps::PrintWindow;
use windows_sys::Win32::System::JobObjects::IsProcessInJob;
use windows_sys::Win32::System::SystemServices::{MK_LBUTTON, MK_MBUTTON, MK_RBUTTON};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
use windows_sys::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetAncestor, GetForegroundWindow, GetSystemMetrics, GetWindowRect,
    GetWindowTextW, GetWindowThreadProcessId, IsHungAppWindow, EnumChildWindows, GetClassNameW, IsWindowVisible, PostMessageW, SendMessageTimeoutW,
    SetForegroundWindow, WindowFromPoint, GA_ROOT, HTCLIENT, HTCLOSE, SMTO_ABORTIFHUNG,
    PW_RENDERFULLCONTENT, SM_CXSCREEN, SM_CYSCREEN, WHEEL_DELTA, WM_CLOSE, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN,
    WM_LBUTTONUP, WM_MBUTTONDBLCLK, WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL,
    WM_NCHITTEST, WM_RBUTTONDBLCLK, WM_RBUTTONDOWN, WM_RBUTTONUP,
};

use crate::broker::Broker;
use crate::frames::Frame;
use crate::profile::DesktopMode;
use crate::sandbox::Sandbox;

type RpcResult<T> = Result<T, (i32, String)>;

/// Pause between input events so programs that poll once per frame see each one.
const STEP: Duration = Duration::from_millis(30);

impl Broker {
    pub async fn rpc_desktop_screenshot(
        self: &Arc<Self>,
        client_id: u64,
        p: DesktopScreenshotParams,
    ) -> RpcResult<DesktopScreenshot> {
        let sandbox = self.desktop_sandbox(client_id, &p.sandbox_id)?;
        if let Some(remote) = sandbox.remote.clone() {
            let inner = DesktopScreenshotParams {
                sandbox_id: remote.inner_sandbox_id.clone(),
                ..p
            };
            return remote.request(M_DESKTOP_SCREENSHOT, inner).await;
        }
        blocking(move || screenshot(&sandbox, p.source)).await
    }

    pub async fn rpc_desktop_input(
        self: &Arc<Self>,
        client_id: u64,
        mut p: DesktopInputParams,
    ) -> RpcResult<serde_json::Value> {
        let sandbox = self.desktop_sandbox(client_id, &p.sandbox_id)?;
        if let Some(remote) = sandbox.remote.clone() {
            p.sandbox_id = remote.inner_sandbox_id.clone();
            return remote.request(M_DESKTOP_INPUT, p).await;
        }
        blocking(move || perform(&sandbox, &p)).await?;
        Ok(serde_json::json!({"ok": true}))
    }

    /// The caller's sandbox, if its desktop is one the user is not looking at.
    fn desktop_sandbox(&self, client_id: u64, sandbox_id: &str) -> RpcResult<Arc<Sandbox>> {
        if !self.can_control_sandbox(client_id, sandbox_id) {
            return Err((err::NOT_FOUND, format!("unknown sandbox {sandbox_id}")));
        }
        let sandbox = self.sandbox(sandbox_id).map_err(|e| (err::NOT_FOUND, e))?;
        if sandbox.remote.is_none() && !self.inner.load(Ordering::SeqCst) {
            return Err((
                err::UNSUPPORTED,
                "desktop access needs an own-session host (mxc-session or windows-sandbox)".into(),
            ));
        }
        if sandbox.policy.profile.ui.desktop != DesktopMode::Inherit {
            return Err((
                err::UNSUPPORTED,
                "desktop access needs ui.desktop = \"inherit\" (the session's own desktop)".into(),
            ));
        }
        Ok(sandbox)
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> RpcResult<T> {
    tokio::task::spawn_blocking(move || {
        // Screen coordinates must be physical pixels, matching the capture.
        unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
        work()
    })
    .await
    .map_err(|e| (err::INTERNAL_ERROR, e.to_string()))?
    .map_err(|e| (err::INTERNAL_ERROR, e))
}

fn owned_by_sandbox(sandbox: &Sandbox, window: HWND) -> bool {
    unsafe {
        let mut pid = 0;
        if window.is_null() || GetWindowThreadProcessId(window, &mut pid) == 0 {
            return false;
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return false;
        }
        let mut in_job = 0;
        let ok = sandbox
            .job
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|job| IsProcessInJob(process, job.0, &mut in_job) != 0);
        CloseHandle(process);
        ok && in_job != 0
    }
}

struct Listing<'a> {
    sandbox: &'a Sandbox,
    /// Front to back.
    windows: Vec<(HWND, DesktopWindow)>,
}

unsafe extern "system" fn list_window(window: HWND, state: LPARAM) -> i32 {
    let listing = &mut *(state as *mut Listing);
    let mut rect: RECT = std::mem::zeroed();
    if IsWindowVisible(window) == 0
        || !owned_by_sandbox(listing.sandbox, window)
        || GetWindowRect(window, &mut rect) == 0
        || rect.right <= rect.left
        || rect.bottom <= rect.top
    {
        return 1;
    }
    let mut title = [0u16; 256];
    let len = GetWindowTextW(window, title.as_mut_ptr(), title.len() as i32);
    listing.windows.push((window, DesktopWindow {
        title: String::from_utf16_lossy(&title[..len.max(0) as usize]),
        x: rect.left,
        y: rect.top,
        width: rect.right - rect.left,
        height: rect.bottom - rect.top,
        focused: GetForegroundWindow() == window,
        gpu: None,
    }));
    1
}

fn screenshot(sandbox: &Sandbox, source: ScreenshotSource) -> Result<DesktopScreenshot, String> {
    let mut listing = Listing {
        sandbox,
        windows: Vec::new(),
    };
    unsafe { EnumWindows(Some(list_window), &mut listing as *mut Listing as LPARAM) };
    let frames = sandbox.frames.snapshot();
    // Frames belong to the window that presented, often a child of a listed one.
    let layers: Vec<Vec<&Frame>> = listing
        .windows
        .iter_mut()
        .map(|(handle, window)| {
            let layers: Vec<&Frame> = frames
                .iter()
                .filter(|f| unsafe { GetAncestor(f.window, GA_ROOT) } == *handle)
                .collect();
            window.gpu = layers.first().map(|f| f.api.to_string());
            layers
        })
        .collect();
    let (width, height, rgb) = capture(&listing.windows, &layers, source)?;
    let mut png_bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut png_bytes, width as u32, height as u32);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder
        .write_header()
        .and_then(|mut w| w.write_image_data(&rgb))
        .map_err(|e| format!("encode png: {e}"))?;
    Ok(DesktopScreenshot {
        data: crate::util::encode_b64(&png_bytes),
        width,
        height,
        notes: listing
            .windows
            .iter()
            .any(|(handle, _)| is_chromium(*handle))
            .then(|| CHROMIUM_NOTE.to_string())
            .into_iter()
            .collect(),
        windows: listing.windows.into_iter().map(|(_, window)| window).collect(),
    })
}

const CHROMIUM_NOTE: &str = "A Chromium window is on screen (Chrome, Edge, Electron or WebView2). \
This session has no compositor, so its content is black unless it was started with \
--in-process-gpu --disable-direct-composition: close all its instances and relaunch with those flags. \
--disable-gpu alone does not help. If the page never loads (the tab stays \"Untitled\"), add --no-sandbox; \
that removes Chromium's own isolation of web content, leaving only this sandbox, so use it for trusted pages only. \
For WebView2, put the flags in the WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS environment variable.";

/// Whether `window` or a window inside it is one of Chromium's.
fn is_chromium(window: HWND) -> bool {
    fn chromium_class(window: HWND) -> bool {
        let mut name = [0u16; 64];
        let length = unsafe { GetClassNameW(window, name.as_mut_ptr(), name.len() as i32) };
        String::from_utf16_lossy(&name[..length.max(0) as usize]).starts_with("Chrome_WidgetWin_")
    }
    unsafe extern "system" fn visit(child: HWND, found: LPARAM) -> i32 {
        let found = unsafe { &mut *(found as *mut bool) };
        *found = chromium_class(child);
        i32::from(!*found)
    }
    let mut found = chromium_class(window);
    if !found {
        unsafe { EnumChildWindows(window, Some(visit), &mut found as *mut bool as LPARAM) };
    }
    found
}

/// An off-screen 32-bit top-down bitmap with a device context to draw into it.
struct Canvas {
    dc: HDC,
    bitmap: HBITMAP,
    previous: HGDIOBJ,
    bits: *mut u8,
    len: usize,
}

impl Canvas {
    fn new(width: i32, height: i32) -> Result<Self, String> {
        unsafe {
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            info.bmiHeader.biWidth = width;
            info.bmiHeader.biHeight = -height;
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            let dc = CreateCompatibleDC(std::ptr::null_mut());
            let mut bits = std::ptr::null_mut();
            let bitmap = CreateDIBSection(
                dc,
                &info,
                DIB_RGB_COLORS,
                &mut bits,
                std::ptr::null_mut(),
                0,
            );
            if bitmap.is_null() {
                let error = std::io::Error::last_os_error();
                DeleteDC(dc);
                return Err(format!("CreateDIBSection {width}x{height}: {error}"));
            }
            Ok(Self {
                previous: SelectObject(dc, bitmap),
                dc,
                bitmap,
                bits: bits.cast(),
                len: width as usize * height as usize * 4,
            })
        }
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        unsafe {
            SelectObject(self.dc, self.previous);
            DeleteObject(self.bitmap);
            DeleteDC(self.dc);
        }
    }
}

/// The sandbox's windows drawn at their positions on a black screen, as RGB rows.
///
/// Each window is asked to paint itself, and the frames it presented on the GPU
/// go on top: with no desktop compositor neither reaches the screen surface
/// reliably, and that may show other users of the session.
fn capture(
    windows: &[(HWND, DesktopWindow)],
    layers: &[Vec<&Frame>],
    source: ScreenshotSource,
) -> Result<(i32, i32, Vec<u8>), String> {
    let (width, height) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
    let screen = Canvas::new(width, height)?;
    // Back to front.
    for ((handle, window), frames) in windows.iter().zip(layers).rev() {
        // PrintWindow waits for the window's thread; a hung one would block forever.
        if source != ScreenshotSource::Gpu && unsafe { IsHungAppWindow(*handle) } == 0 {
            let image = Canvas::new(window.width, window.height)?;
            unsafe {
                if PrintWindow(*handle, image.dc, PW_RENDERFULLCONTENT) != 0 {
                    BitBlt(
                        screen.dc,
                        window.x,
                        window.y,
                        window.width,
                        window.height,
                        image.dc,
                        0,
                        0,
                        SRCCOPY,
                    );
                }
            }
        }
        if source != ScreenshotSource::Gdi {
            for frame in frames {
                let mut origin = POINT { x: 0, y: 0 };
                if unsafe { IsWindowVisible(frame.window) != 0 && ClientToScreen(frame.window, &mut origin) != 0 } {
                    unsafe { GdiFlush() };
                    let pixels = unsafe { std::slice::from_raw_parts_mut(screen.bits, screen.len) };
                    draw(pixels, (width, height), frame, (origin.x, origin.y));
                }
            }
        }
    }
    let bgra = unsafe {
        GdiFlush();
        std::slice::from_raw_parts(screen.bits, screen.len)
    };
    let mut rgb = Vec::with_capacity(bgra.len() / 4 * 3);
    for pixel in bgra.chunks_exact(4) {
        rgb.extend_from_slice(&[pixel[2], pixel[1], pixel[0]]);
    }
    Ok((width, height, rgb))
}

/// Copies the part of `frame` that lands on the screen when placed at `(x, y)`.
fn draw(screen: &mut [u8], (width, height): (i32, i32), frame: &Frame, (x, y): (i32, i32)) {
    let left = x.max(0);
    let right = x.saturating_add(frame.width).min(width);
    if right <= left {
        return;
    }
    let run = (right - left) as usize * 4;
    for row in y.max(0)..y.saturating_add(frame.height).min(height) {
        let from = ((row - y) as usize * frame.width as usize + (left - x) as usize) * 4;
        let to = (row as usize * width as usize + left as usize) * 4;
        screen[to..to + run].copy_from_slice(&frame.bgra[from..from + run]);
    }
}

fn point(x: Option<i32>, y: Option<i32>) -> Result<(i32, i32), String> {
    x.zip(y).ok_or_else(|| "this action needs x and y".into())
}

/// The sandbox window under a screen point.
fn window_at(sandbox: &Sandbox, (x, y): (i32, i32)) -> Result<HWND, String> {
    let window = unsafe { WindowFromPoint(POINT { x, y }) };
    if owned_by_sandbox(sandbox, window) {
        Ok(window)
    } else {
        Err(format!("({x}, {y}) is not inside a window of this sandbox"))
    }
}

/// This session has no mouse device: the cursor never moves and `SendInput`
/// pointer events go nowhere. Post the messages a real mouse would produce.
fn post(window: HWND, message: u32, wparam: u32, (x, y): (i32, i32)) -> Result<(), String> {
    let lparam = ((y as u32 & 0xFFFF) << 16 | (x as u32 & 0xFFFF)) as LPARAM;
    let ok = unsafe { PostMessageW(window, message, wparam as usize, lparam) };
    std::thread::sleep(STEP);
    if ok == 0 {
        Err(format!("PostMessageW: {}", std::io::Error::last_os_error()))
    } else {
        Ok(())
    }
}

fn client_point(window: HWND, (x, y): (i32, i32)) -> (i32, i32) {
    let mut point = POINT { x, y };
    unsafe { ScreenToClient(window, &mut point) };
    (point.x, point.y)
}

#[derive(Clone, Copy)]
struct Button {
    down: u32,
    up: u32,
    double: u32,
    held: u32,
}

/// Press and release at a screen point. Only the client area and the window's
/// close box respond; other non-client areas (resize, menus) are refused.
fn click(sandbox: &Sandbox, at: (i32, i32), button: Button, count: u32) -> Result<(), String> {
    let window = window_at(sandbox, at)?;
    let screen = ((at.1 as u32 & 0xFFFF) << 16 | (at.0 as u32 & 0xFFFF)) as LPARAM;
    let mut hit = 0usize;
    unsafe {
        SendMessageTimeoutW(window, WM_NCHITTEST, 0, screen, SMTO_ABORTIFHUNG, 1000, &mut hit)
    };
    match hit as u32 {
        HTCLIENT => {}
        HTCLOSE => return post(window, WM_CLOSE, 0, (0, 0)),
        _ => return Err("only the client area and the close button can be clicked".into()),
    }
    unsafe { SetForegroundWindow(GetAncestor(window, GA_ROOT)) };
    let local = client_point(window, at);
    post(window, WM_MOUSEMOVE, 0, local)?;
    for i in 0..count {
        let down = if i == 0 { button.down } else { button.double };
        post(window, down, button.held, local)?;
        post(window, button.up, 0, local)?;
    }
    Ok(())
}

fn send(inputs: &[INPUT]) -> Result<(), String> {
    let sent = unsafe {
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            std::mem::size_of::<INPUT>() as i32,
        )
    };
    std::thread::sleep(STEP);
    if sent as usize == inputs.len() {
        Ok(())
    } else {
        Err(format!("SendInput: {}", std::io::Error::last_os_error()))
    }
}

fn keyboard(vk: u16, scan: u16, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn perform(sandbox: &Sandbox, p: &DesktopInputParams) -> Result<(), String> {
    let button = match p.button.as_deref().unwrap_or("left") {
        "left" => Button { down: WM_LBUTTONDOWN, up: WM_LBUTTONUP, double: WM_LBUTTONDBLCLK, held: MK_LBUTTON },
        "right" => Button { down: WM_RBUTTONDOWN, up: WM_RBUTTONUP, double: WM_RBUTTONDBLCLK, held: MK_RBUTTON },
        "middle" => Button { down: WM_MBUTTONDOWN, up: WM_MBUTTONUP, double: WM_MBUTTONDBLCLK, held: MK_MBUTTON },
        other => return Err(format!("unknown button {other}")),
    };
    let require_focus = || {
        if owned_by_sandbox(sandbox, unsafe { GetForegroundWindow() }) {
            Ok(())
        } else {
            Err("no window of this sandbox has keyboard focus; click one first".to_string())
        }
    };
    match p.action.as_str() {
        "move" => {
            let at = point(p.x, p.y)?;
            let window = window_at(sandbox, at)?;
            post(window, WM_MOUSEMOVE, 0, client_point(window, at))
        }
        "click" => click(sandbox, point(p.x, p.y)?, button, 1),
        "double_click" => click(sandbox, point(p.x, p.y)?, button, 2),
        "drag" => {
            let from = point(p.x, p.y)?;
            let to = point(p.to_x, p.to_y)?;
            // Like a captured mouse, the whole drag belongs to the starting window.
            let window = window_at(sandbox, from)?;
            post(window, WM_MOUSEMOVE, 0, client_point(window, from))?;
            post(window, button.down, button.held, client_point(window, from))?;
            // Intermediate points: drag detection needs motion, not a jump.
            for i in 1..=8 {
                let at = (from.0 + (to.0 - from.0) * i / 8, from.1 + (to.1 - from.1) * i / 8);
                post(window, WM_MOUSEMOVE, button.held, client_point(window, at))?;
            }
            post(window, button.up, 0, client_point(window, to))
        }
        "scroll" => {
            let at = point(p.x, p.y)?;
            let notches = p.delta.ok_or("scroll needs delta (notches, positive is up)")?;
            let amount = notches.clamp(-100, 100) * WHEEL_DELTA as i32;
            // Wheel messages carry screen coordinates.
            post(window_at(sandbox, at)?, WM_MOUSEWHEEL, (amount as u32) << 16, at)
        }
        "type" => {
            let text = p.text.as_deref().ok_or("type needs text")?;
            for unit in text.encode_utf16().filter(|&u| u != u16::from(b'\r')) {
                require_focus()?;
                let (vk, scan, flags) = if unit == u16::from(b'\n') {
                    (VK_RETURN, 0, 0)
                } else {
                    (0, unit, KEYEVENTF_UNICODE)
                };
                send(&[keyboard(vk, scan, flags), keyboard(vk, scan, flags | KEYEVENTF_KEYUP)])?;
            }
            Ok(())
        }
        "key" => {
            let chord = parse_chord(p.keys.as_deref().ok_or("key needs keys")?)?;
            require_focus()?;
            let press: Vec<INPUT> = chord.iter().map(|&vk| key_event(vk, 0)).collect();
            let release: Vec<INPUT> = chord
                .iter()
                .rev()
                .map(|&vk| key_event(vk, KEYEVENTF_KEYUP))
                .collect();
            let pressed = send(&press);
            send(&release)?;
            pressed
        }
        other => Err(format!("unknown action {other}")),
    }
}

/// A key press carrying its scan code, which games read instead of the VK.
fn key_event(vk: u16, flags: u32) -> INPUT {
    let scan = unsafe { MapVirtualKeyW(u32::from(vk), MAPVK_VK_TO_VSC) } as u16;
    let extended = matches!(
        vk,
        VK_LEFT | VK_RIGHT | VK_UP | VK_DOWN | VK_HOME | VK_END | VK_PRIOR | VK_NEXT | VK_INSERT
            | VK_DELETE
    );
    keyboard(vk, scan, flags | if extended { KEYEVENTF_EXTENDEDKEY } else { 0 })
}

/// Virtual keys for `ctrl+shift+s`, modifiers first. Shell shortcuts are refused:
/// they reach the unsandboxed session rather than the focused window.
fn parse_chord(keys: &str) -> Result<Vec<u16>, String> {
    let mut chord = Vec::new();
    let parts: Vec<String> = keys.split('+').map(|k| k.trim().to_ascii_lowercase()).collect();
    for name in &parts {
        let vk = match name.as_str() {
            "ctrl" | "control" => VK_CONTROL,
            "shift" => VK_SHIFT,
            "alt" => VK_MENU,
            "enter" | "return" => VK_RETURN,
            "escape" | "esc" => VK_ESCAPE,
            "tab" => VK_TAB,
            "space" => VK_SPACE,
            "backspace" => VK_BACK,
            "delete" => VK_DELETE,
            "insert" => VK_INSERT,
            "home" => VK_HOME,
            "end" => VK_END,
            "pageup" => VK_PRIOR,
            "pagedown" => VK_NEXT,
            "up" => VK_UP,
            "down" => VK_DOWN,
            "left" => VK_LEFT,
            "right" => VK_RIGHT,
            other => function_key(other)
                .or_else(|| character_key(other))
                .ok_or_else(|| format!("unknown or refused key {name:?}"))?,
        };
        chord.push(vk);
    }
    let has = |vk| chord.contains(&vk);
    if (has(VK_CONTROL) && (has(VK_ESCAPE) || has(VK_MENU)))
        || (has(VK_MENU) && (has(VK_TAB) || has(VK_ESCAPE)))
    {
        return Err(format!("{keys:?} is a system shortcut and is refused"));
    }
    Ok(chord)
}

fn function_key(name: &str) -> Option<u16> {
    let n: u16 = name.strip_prefix('f')?.parse().ok()?;
    (1..=24).contains(&n).then(|| VK_F1 + n - 1)
}

fn character_key(name: &str) -> Option<u16> {
    let mut units = name.encode_utf16();
    let (Some(unit), None) = (units.next(), units.next()) else {
        return None;
    };
    let scan = unsafe { VkKeyScanW(unit) };
    (scan != -1).then_some(scan as u16 & 0xFF)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_clipped_to_the_screen() {
        let frame = Frame {
            window: std::ptr::null_mut(),
            width: 2,
            height: 2,
            api: "opengl",
            bgra: (1u8..=16).collect(),
        };
        // A 3x2 screen with the frame hanging off its top right corner.
        let mut screen = vec![0u8; 3 * 2 * 4];
        draw(&mut screen, (3, 2), &frame, (2, -1));
        let mut expected = vec![0u8; 24];
        expected[8..12].copy_from_slice(&[9, 10, 11, 12]);
        assert_eq!(screen, expected);
        for off_screen in [(3, 0), (-2, 0), (0, 2), (i32::MAX, i32::MAX), (i32::MIN, i32::MIN)] {
            draw(&mut screen, (3, 2), &frame, off_screen);
        }
        assert_eq!(screen, expected);
    }

    #[test]
    fn chords_parse_and_shell_shortcuts_are_refused() {
        assert_eq!(parse_chord("Ctrl+Shift+S").unwrap(), vec![VK_CONTROL, VK_SHIFT, 0x53]);
        assert_eq!(parse_chord("f5").unwrap(), vec![VK_F5]);
        assert_eq!(parse_chord("alt+f4").unwrap(), vec![VK_MENU, VK_F4]);
        for refused in ["win+r", "meta", "ctrl+esc", "alt+tab", "ctrl+alt+delete", "f25", "ab"] {
            assert!(parse_chord(refused).is_err(), "{refused}");
        }
    }
}
