# Command line

`lowbox` talks to a running `lowboxd`.

```powershell
lowbox exec --profile godot-dev -- godot --editor
lowbox exec --policy-file .\dev.toml --workspace C:\work\proj --host windows-sandbox -- godot --editor
lowbox exec --policy-file .\dev.toml --workspace C:\work\proj --approve allow_once -- cmd /c dir
lowbox exec --policy-file .\dev.toml --learn -- cargo build
lowbox sandbox list
lowbox grants list sb_7f3a
lowbox grants add sb_7f3a --kind file --target C:\work\proj --access write --scope always
lowbox grants revoke gr_1234
lowbox profile check .\dev.toml
lowbox users list                        # temporary MXC accounts
lowbox users prune --dry-run             # show what would be signed out/removed
lowbox users prune                       # sign out and remove unused ones
lowbox approve --decision allow_once     # harness-style approver client
lowbox ping
```

## Approvals

With `--approve <decision>`, the command answers its own requests. The decisions
are `deny`, `deny_session`, `allow_once`, `allow_session` and `allow_always`.

Without it, requests go to any connected approver, and are denied with reason
`timeout` if none answers in time. `lowbox approve` connects as an approver and
can answer requests for sandboxes that another client created. It receives the
requests that are already waiting.

## Interactive programs

`--pty COLSxROWS` passes your keyboard input and window size through to the
command, and restores the console when it exits.

## Ownership

You can change grants only on sandboxes that your own connection created, so a
separate `lowbox` call cannot change them. Observers can read but not change.

`lowbox sandbox destroy <id> --keep-home` copies the sandbox home to
`<data_dir>\kept_homes\<id>\AC` before removing the sandbox. MXC sessions keep
the home in the session instead, and restore it in the next sandbox with the
same name.
