# Development

Run these from the repository root:

```powershell
cargo build --workspace
cargo test --workspace
bun install
bun run typecheck
bun test packages/lowbox-client packages/omp-lowbox
```

Detours is built from the source bundled with the `detours-sys` crate.

The integration tests are in `crates/lowboxd/tests/broker_flow.rs`. They start a
broker on a test pipe and create sandboxes on your machine. The session host
tests use stand-ins, so they do not start a virtual machine or container.

To run a broker you built, grant sandboxed processes access to its folder:

```powershell
icacls target\release /grant "*S-1-15-2-1:(OI)(CI)RX" "*S-1-15-2-2:(OI)(CI)RX"
target\release\lowboxd.exe
```

One broker can use a data directory at a time. Pass `--data-dir` and `--pipe` to
run a second one. `LOWBOX_DATA_DIR`, `LOWBOX_PIPE` and `LOWBOX_HOOK_DLL` set the
same things as the options.
