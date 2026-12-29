# Profiles

A profile describes what a sandbox may do. Save it as
`%ProgramData%\lowbox\profiles\<name>.toml`, or pass it as TOML or JSON in the
`policy` field of `sandbox.create`.

```toml
schema = 1

[sandbox]
name = "godot-dev"
tier = "appcontainer"          # appcontainer | lpac | restricted
capabilities = []

[host]
kind = "local"                 # local | mxc-session | windows-sandbox | windows-container
# image = "mcr.microsoft.com/windows/servercore:ltsc2025"  # windows-container
# isolation = "hyperv"          # windows-container: default | process | hyperv

[filesystem]
read  = ["C:/Program Files/Godot/**", "${WORKSPACE}/**"]
write = ["${WORKSPACE}/**", "${SANDBOX_HOME}/**"]
deny  = ["${USERPROFILE}/.ssh/**", "**/.env", "**/*.pfx"]
on_denied = "prompt"           # prompt | deny
probe = "deny_quietly"         # deny_quietly | prompt
unc = "deny"                   # deny | prompt
max_tree_entries = 200000      # refuse larger folders; 0 = no limit

[registry]
read  = ["HKCU\\Software\\MyApp\\**"]
write = ["HKCU\\Software\\MyApp\\State\\**"]
deny  = ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\**"]
on_denied = "prompt"           # prompt | deny

[network]
mode = "filtered"              # none | filtered | full
allow = ["github.com:443", "*.nuget.org:443", "crates.io:443"]
on_unknown = "prompt"          # prompt | deny

[process]
max_processes = 64
memory_limit_mb = 8192
cpu_rate_percent = 80
default_timeout_ms = 600000
inject_children = true
disable_win32k = false         # true blocks git, shells and GUI programs

[ui]
desktop = "private"            # inherit | private | none
clipboard = "none"             # none | read | write | both

[env]
inherit = ["PATH", "SystemRoot", "PATHEXT", "ComSpec"]
set = { TEMP = "${SANDBOX_HOME}/tmp", APPDATA = "${SANDBOX_HOME}/appdata", CARGO_HOME = "${SANDBOX_HOME}/cargo" }

[[inject]]
image = ["chrome.exe", "msedge.exe", "electron.exe"]
args_exclude = ["--type=*"]
mode = "hook"

[[inject]]
image = ["chrome.exe", "msedge.exe", "electron.exe"]
mode = "skip"
```

## Files

- Globs match normalized DOS paths without regard to case. `*` stays within one
  folder and `**` crosses folders.
- A relative pattern that does not start with `**` is relative to the workspace.
- `read` allows listing and running files. `write` also allows reading,
  creating, renaming and deleting.
- `deny` overrides every other rule.
- lowbox refuses standing access to a drive root, `%SystemRoot%`,
  `%ProgramFiles%` or your profile folder. Grant a narrower path.

## Registry

- Write paths as `HKLM\...`, `HKCU\...` or `HKU\<sid>\...`.
- `deny` overrides other rules, and `write` includes `read`.
- A standing rule cannot name a whole hive.
- Registry access does not change registry permissions. The broker opens the key
  as you and hands the handle to the sandboxed process.

## Grants and timeouts

Grants you allow "always" are saved in `<profile>.grants.toml` next to the
profile. An unanswered request is denied after `approval_timeout_ms` (default
120000), set at the top of the profile or as `[approvals] timeout_ms`.
