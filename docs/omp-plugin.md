# oh-my-pi plugin

`omp-lowbox` runs the agent's shell commands in a lowbox sandbox and limits what
its other tools can do.

## Install

Follow the [install steps](../README.md#install), then:

```powershell
bun install
omp plugin link packages/omp-lowbox
```

To try it for one session, use `omp -e packages/omp-lowbox/src/extension.ts`.

## Commands

`/lowbox status|start|stop|off|list|grants|approvals|help`

`start` shows the settings and asks you to confirm. If `autoStart` fails, host
tools stay blocked until you run `/lowbox off`.

The agent can also propose a sandbox with `lowbox_design_sandbox`. You see its
settings and confirm before it is created. Your deny rules are kept.

## While a sandbox is active

- `bash` and your `!` commands run in the sandbox, with a working directory
  inside the session folder. The `async`, `name` and `ready` options are
  refused.
- `read`, `write`, `edit`, `glob`, `grep` and `find` run in `omp`, outside the
  sandbox. The plugin limits them to the session folder and the profile's rules.
  `local://` paths are allowed, and `skill://` paths can be read. The agent uses
  `bash` for anything else, so that lowbox can ask you.
- Other tools, Python cells and subagents are blocked. `allowHostTools`
  re-enables the tools you name, and they run outside the sandbox.

## Python in the sandbox

`sandbox_eval` runs Python cells inside the sandbox. Variables persist until the
sandbox closes, a cell times out, or the agent asks for a reset. The tool appears
when the sandbox has a Python.

Without `pythonPath`, the plugin uses the first suitable `python` on your `PATH`,
then those the `py` launcher lists. It needs a full Python 3.8 or later, not a
virtual environment. The sandbox gets read access to that Python's folder.

The Python must be readable by sandboxed processes. One under `Program Files` or
your user folder works. One in a folder such as `C:\Python311` does not until you
run this as administrator, which lets every AppContainer app read the folder:

```powershell
icacls C:\Python311 /grant "*S-1-15-2-1:(OI)(CI)RX"
```

Cells have these helpers:

- `completion(prompt, model, system, schema)` and `judge(value, question)` ask
  a model. `omp` makes the request, so your credentials stay outside the
  sandbox. A cell can make 20 requests.
- `display(value)` returns an image to the agent.
- `launch_browser()` returns a Playwright browser.

`omp`'s own `eval` helpers, such as `tool`, `agent` and `browser`, are not
available. Cells are Python only.

### Browser

Install Playwright for the same Python version into a folder of its own:

```powershell
python -m pip install --target $env:LOCALAPPDATA\lowbox\python playwright
omp plugin config set omp-lowbox pythonPackages "$env:LOCALAPPDATA\lowbox\python"
```

Edge hangs in an MXC session, which `ownSession` uses. Install Chromium's
headless shell beside the Python packages and `launch_browser()` uses it on
both `local` and MXC:

```powershell
$env:PYTHONPATH = "$env:LOCALAPPDATA\lowbox\python"
$env:PLAYWRIGHT_BROWSERS_PATH = "$env:PYTHONPATH\browsers"
C:\Python39\python.exe -m playwright install --only-shell chromium
```

`launch_browser()` starts a headless browser inside the sandbox, so the profile's
file and network rules apply to it. It is Edge unless the shell is installed. The
browser runs without its own sandbox, which cannot nest inside lowbox. A hostile page could reach whatever the lowbox sandbox can,
including a writable project folder. With `networkMode` `none`, the browser can
open only local files.

The browser asks for files outside the sandbox as it starts, Edge for many more
than the shell. Choose "Deny for
session" for requests you do not want to allow.

## Starting the broker

With `autoSpawn` on, the plugin starts `lowboxd` when none is running. The broker
has no window, is not elevated even if `omp` is, and stays running after `omp`
exits. Its log is discarded, so run `lowboxd` yourself to read it.

## Settings

Set a value with `omp plugin config set omp-lowbox <key> <value>`, or in
`.omp/plugin-overrides.json`.

| Key | Default | Meaning |
|---|---|---|
| `autoStart` | `false` | create the sandbox at session start |
| `host` / `isolation` / `image` | `local` / `default` / empty | session host |
| `tier` | `appcontainer` | `appcontainer`, `lpac`, `restricted` |
| `workspaceAccess` | `read-write` | or `read-only` |
| `tools` | `git` | presets: `git`, `es`, `godot`, `node`, `python`, `cargo` |
| `readRoots` / `writeRoots` / `denyRoots` | empty | `;` or newline separated |
| `networkMode` / `networkAllow` | `none` / empty | `filtered` needs `lowbox-priv` |
| `desktop` | `private` | `inherit`, `private`, `none` |
| `ownSession` | `false` | local host becomes `mxc-session`, with its own desktop, for GUI tools |
| `shell` / `shellPath` | `auto` / empty | `auto` picks `cmd`, or Git Bash on the `restricted` tier |
| `approvalMode` | `prompt` | `deny`, or `external` (leave for `lowbox approve`) |
| `approvalTimeoutMs` | `120000` | unanswered requests are denied |
| `keepHome` | `false` | keep the sandbox home on destroy |
| `lowboxPipe` | empty | broker pipe override |
| `autoSpawn` | `true` | start `lowboxd` when nothing listens on the pipe |
| `lowboxdPath` | `%LOCALAPPDATA%\lowbox\bin\lowboxd.exe` | broker to start |
| `pythonPath` | detected | `python.exe` for `sandbox_eval` |
| `pythonPackages` | empty | package folder for `sandbox_eval` |
| `allowHostTools` | empty | comma-separated host tools allowed while sandboxed |

`readRoots`, `writeRoots` and `denyRoots` add to the profile. Tool presets are
not found for `windows-sandbox` and `windows-container`, so give those hosts
guest paths.

On the `local` host, `PATH` holds only Windows and the preset tools, so call other
programs by full path. Registry keys without a rule are denied without asking.
Commands may ask to list the folders above your project. "Deny for session"
stops the question, though PowerShell needs access to resolve relative paths.

## Approvals

Each request offers Allow once, Allow for session, Allow always, Allow parent
folder, Deny and Deny for session. Parent folder applies to files, never to a
protected root. When requests pile up, one summary offers to allow all for the
session or deny them.

Closing the prompt denies the request, and so does running without a UI. The
prompt closes if the request is answered elsewhere.

## Other front ends

Front ends that drive `omp` over RPC, such as Paseo, show approvals as question
cards. Their permission mode still applies to tool calls, separately from lowbox
approvals. Their own tools, such as `create_agent` or `browser_*`, are blocked
unless listed in `allowHostTools`. Changing the permission mode restarts `omp`,
so run `/lowbox start` again unless `autoStart` is on.

## Security limits

- `omp`, model traffic and the file tools stay outside the sandbox.
- The file tool guard checks the path named in a call. A search of an allowed
  folder can still list files that match a deny rule, and a sandboxed process
  could get past the check by swapping in a junction at the right moment.
- The plugin denies the sandbox access to `.omp/` in your project, so that it
  cannot change settings or extensions that `omp` trusts. This needs the hook
  DLL.
- Review files the sandbox wrote before you run them outside it.
