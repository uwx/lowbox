# lowbox

lowbox runs an AI agent's tools in a Windows sandbox. You decide which files,
registry keys and hosts they can reach. When a command tries to open something
else, you can allow or deny it while the command waits.

The broker, `lowboxd`, runs commands in an AppContainer. The name comes from the
Windows kernel, which calls an AppContainer token a "lowbox" token.

You can use lowbox from the `lowbox`
command line, from TypeScript or Rust, or through a plugin for
[oh-my-pi](docs/omp-plugin.md) (`omp`).

## Requirements

- Windows x64.
- To build: Rust with the MSVC toolchain, and Visual Studio Build Tools.
- For the plugin and TypeScript client: [Bun](https://bun.sh).

## Install

Build from the repository root:

```powershell
cargo build --workspace --release
```

Copy the programs to the folder where the plugin looks for them, then let
sandboxed processes load the hook DLL from it:

```powershell
$bin = "$env:LOCALAPPDATA\lowbox\bin"
New-Item -ItemType Directory -Force $bin
Copy-Item target\release\lowbox*.exe, target\release\lowbox_hook.dll $bin
icacls $bin /grant "*S-1-15-2-1:(OI)(CI)RX" "*S-1-15-2-2:(OI)(CI)RX"
```

This setup needs no administrator rights. It cannot filter network traffic by
host.

### Network filtering

`network.mode = "filtered"` needs the `lowbox-priv` service, which runs as
LocalSystem. Put the programs in a folder that only administrators can write to,
such as `C:\Program Files\lowbox`, and run this there as administrator:

```powershell
.\lowbox-setup.exe install
```

Do not install the service from `%LOCALAPPDATA%`: any program running as you
could replace it and gain SYSTEM rights. The service only accepts the `lowboxd`
in its own folder. The plugin offers to do this setup when it needs the service.

`.\lowbox-setup.exe uninstall` removes the service and the folder permissions.

## Use with oh-my-pi

```powershell
bun install
omp plugin link packages/omp-lowbox
```

In an `omp` session, run `/lowbox start` and confirm the settings. The plugin
starts `lowboxd` if needed. Shell commands then run in the sandbox. See
[the plugin guide](docs/omp-plugin.md).

## Use from the command line

Add the install folder to `PATH` in each terminal, then start the broker and
leave it running:

```powershell
$env:PATH += ";$env:LOCALAPPDATA\lowbox\bin"
lowboxd
```

Save this as `dev.toml`:

```toml
schema = 1

[sandbox]
name = "dev"
tier = "appcontainer"

[filesystem]
read  = ["${WORKSPACE}/**"]
write = ["${WORKSPACE}/**", "${SANDBOX_HOME}/**"]
```

In another terminal, run a command in your project:

```powershell
$env:PATH += ";$env:LOCALAPPDATA\lowbox\bin"
lowbox exec --policy-file .\dev.toml --workspace C:\work\proj -- cmd /c dir
```

## Limitations

- The `restricted` tier is weaker: it has no approvals, and it does not enforce
  deny patterns.
- Processes that block DLL injection, such as browser renderers, get no
  approval prompts and no deny patterns. The kernel permissions still apply.
- x86 and ARM64 hook DLLs are not included.
- The TypeScript and Rust clients are not published to a package registry.

## Documentation

- [Profiles](docs/profiles.md): every setting, and how paths are matched
- [Command line](docs/cli.md)
- [oh-my-pi plugin](docs/omp-plugin.md)
- [Screenshots and input](docs/gui.md) for graphical programs
- [Session hosts](docs/session-hosts.md): MXC, Windows Sandbox and containers
- [Broker API and TypeScript client](docs/api.md)
- [How containment works](docs/internals.md)
- [Development](docs/development.md)
