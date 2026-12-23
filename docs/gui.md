# Screenshots and input

With `ownSession` on, or on the `windows-sandbox` host, the
[plugin](omp-plugin.md) gives the agent `sandbox_screenshot` and
`sandbox_computer`. They act only on the sandbox's own windows, not on your
desktop. Windows-key and task switching shortcuts are refused.

`sandbox_computer` can move, click, double-click, drag, scroll, type and press
keys. The API methods are `desktop.screenshot` and `desktop.input`.

## What a screenshot shows

The agent's session has no desktop compositor, so lowbox builds the picture from
the sandbox's windows. It draws what each window paints through GDI, then the
frames that OpenGL, Direct3D and Vulkan programs present. Pass
`source: "gdi"` or `"gpu"` to see one of the two.

Reading back each frame costs time. Do not measure performance while the sandbox
has a display.

## What it cannot capture

- WinUI apps and HDR float formats. WPF windows stay black.
- Programs in the `restricted` tier, or that block DLL injection.
- Direct3D 9 programs in an MXC session, which has no Direct3D 9 device.

## Chrome, Edge and Electron

Start them with these flags, after closing any running instance:

```text
--in-process-gpu --disable-direct-composition
```

`--disable-gpu` does not help. If pages never load, add `--no-sandbox`. This
turns off the browser's own isolation of web content and leaves only lowbox, so
use it for pages you trust. For WebView2, put the flags in
`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`.

## Input in an MXC session

The session has no mouse, so lowbox sends pointer input as window messages.
Programs that read raw input or poll the cursor position do not see it. On the
window frame, only the close button responds. There is no audio device.

Vulkan programs may log `VK_ERROR_SURFACE_LOST_KHR` every frame. Screenshots
still work.
