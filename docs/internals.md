# How containment works

## Parts

| Crate | Purpose |
| --- | --- |
| `lowboxd` | the broker: sandboxes, permissions, approvals, network proxy |
| `lowbox-hook` | `lowbox_hook.dll`, loaded into sandboxed processes |
| `lowbox-priv` | LocalSystem service that sets network filters |
| `lowbox-setup` | installs and removes the service and folder permissions |
| `lowbox-proto` | message types shared by the parts |
| `lowbox-client` | Rust client |
| `lowbox-cli` | the `lowbox` command |

## Process limits

A sandbox is an AppContainer, a less privileged AppContainer (LPAC), or a
restricted token. A job object limits its processes, memory and CPU, and ends
them all when the sandbox closes. `TEMP` and similar variables point into the
sandbox home.

`ui.desktop = "private"` uses a separate desktop. `"none"` also tries a separate
window station. `"inherit"` uses the broker's.

## File permissions

For standing rules, lowbox adds permissions to the named folders and records
each change in `state.db` before making it. Destroying the sandbox removes those
changes, and so does the next broker start after a crash.

For MXC sessions the session's user may also read the attributes of the folders
above the named ones, but not list them.

## Hook DLL

The hook is loaded before a process runs its first instruction. It intercepts
file opens, registry opens and child process creation.

- Deny patterns are checked first, even where permissions would allow the open.
- When Windows denies an open, the hook asks the broker. The broker checks the
  rules, asks you if needed, opens the object itself and hands over the handle.
- "Allow always" adds a permission, and the process retries.
- Looking up one name in a folder above the project, as `cmd`, `xcopy` and .NET
  do to resolve their own path, is answered from that file's attributes. The
  handle they get cannot list the folder; listing it needs approval.
- For MXC sessions, the temporary account's access to the workspace and other
  roots stays while the session is idle for reuse, and is removed when the
  session is shut down. Destroying a sandbox stops (signs out) the session and
  keeps the account; the next sandbox starts it again. Eviction and broker
  shutdown deprovision it; `lowbox users prune` handles accounts left by a
  crash. Created accounts are recorded in `created-users.json` under the data
  dir.
- An AppContainer may only create named pipes under `LOCAL\`. A refused pipe
  name is created there, and the same process opens it there. Without this,
  Node programs hang when they capture a child's output.
- Child processes get the hook too, unless a rule says to skip them or they
  block non-Microsoft DLLs or generated code.

Unhooked children rely on Windows permissions, which cover fixed deny paths but
not glob patterns inside a granted folder. They get no approval prompts.

The hook DLL also copies presented GPU frames for [screenshots](gui.md).

## Approvals

Identical requests are merged. After more than 20 are waiting for one sandbox,
new ones wait behind a single summary request. Reading the name and serial number
of a drive is allowed, because `cmd` needs them, and so is checking that a folder
above a granted one exists. Other read-only probes, and the
folder listing programs fall back to when a probe fails, are denied
without asking by default.

## Network

- `none` gives no network access.
- `full` allows internet and private network access.
- `filtered` blocks outgoing traffic with Windows Filtering Platform rules,
  except to a proxy that allows the listed hosts and asks about others. It needs
  `lowbox-priv`, and creating the sandbox fails without it.

## Restricted tier

This is a fallback for programs that cannot run in an AppContainer. It uses a
write-restricted token with low integrity. Reads follow your own permissions and
writes are limited to granted folders. It has no hook, approvals or deny
patterns, and the proxy settings are advisory.
