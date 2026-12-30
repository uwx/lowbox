# Session hosts

A session host runs the sandbox away from your desktop. Choose one with
`[host] kind` in the profile, `host` in `sandbox.create`, or
`lowbox exec --host`.

| Host | Where the sandbox runs |
| --- | --- |
| `local` | your session |
| `mxc-session` | a separate Windows session under a temporary agent account |
| `windows-sandbox` | a Windows Sandbox virtual machine |
| `windows-container` | a Docker Windows container |

lowbox starts a second broker inside the host and forwards calls to it, so the
API stays the same. IDs from a host start with `mxc_`, `wsb_` or `ctr_`.

## MXC session

Needs a Windows Insider build with isolation sessions, and the MXC executor
(`wxc-exec.exe` or `mxc.exe`). lowbox looks in `%LOCALAPPDATA%\lowbox\mxc` and
`WindowsApps`. Set `LOWBOX_MXC_EXEC` or `LOWBOX_WXC_EXEC` to use another copy.

The session shares your disk, so workspace paths stay the same. lowbox gives the
agent account access to the workspace, and to other files you approve, and
removes that access when the sandbox is destroyed. `HKCU` inside the session is
the agent account's registry, not yours.

A destroyed MXC sandbox leaves its session and temporary agent account alive
for the next sandbox on the same workspace, so files created by that account
stay accessible and the next sandbox starts in well under a second instead of
provisioning again. Up to two idle sessions are kept; the broker shuts them down
when it exits or when a third is needed. With `keep_home`, the sandbox home is
kept and restored in the next sandbox with the same name.

## Windows Sandbox

Needs Windows Pro or Enterprise with Hyper-V, and `wsb.exe` (set `LOWBOX_WSB` to
change it). One Windows Sandbox can run at a time.

## Windows container

Needs Docker Engine set to Windows containers (set `LOWBOX_DOCKER` to change the
client). The default image is `mcr.microsoft.com/windows/servercore:ltsc2025`.

```toml
[host]
kind = "windows-container"
image = "mcr.microsoft.com/windows/servercore:ltsc2025"
isolation = "hyperv"   # default | process | hyperv
```

Process isolation shares your kernel. Use `hyperv` for code you do not trust.

## Virtual machine and container limits

These apply to Windows Sandbox and containers:

- They see only the workspace. A workspace outside `C:` appears as
  `C:\LowboxWorkspace`. Files outside it cannot be reached or approved.
- `filtered` networking is not available. `none` turns networking off, and the
  other modes use the host's network.

`LOWBOX_HOST_OP_TIMEOUT_MS` (default 120000) and
`LOWBOX_HOST_BOOT_TIMEOUT_MS` (default 180000) limit how long a host may take.
When host setup fails, its request files and the executor's log stay in
`hosts/<host id>/` under the broker data directory. For MXC sessions that log
is `provision.log`, `start.log` and so on.
