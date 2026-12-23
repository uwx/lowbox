# Broker API

`lowboxd` speaks JSON-RPC 2.0 over `\\.\pipe\lowbox-<user SID>`, one JSON object
per line. Set `LOWBOX_PIPE` or start the broker with `--pipe` to change the name.

## Methods

Send `hello` first. Put `"approve"` in `wants` to answer approval requests, and
`"observe"` to see sandboxes that other clients created.

| Group | Methods |
| --- | --- |
| Sandboxes | `sandbox.create`, `sandbox.destroy`, `sandbox.list` |
| Commands | `exec.start`, `exec.write`, `exec.close_stdin`, `exec.resize`, `exec.kill`, `exec.wait` |
| Grants | `grant.list`, `grant.add`, `grant.revoke` |
| Approvals | `approval.list`, `approval.respond` |
| Desktop | `desktop.screenshot`, `desktop.input` |

The broker sends the notifications `exec.output`, `exec.exit`,
`approval.request`, `approval.resolved`, `access.denied` and `sandbox.event`.

## Permissions

A client sees the sandboxes it created. An observer also sees others, but cannot
change them: destroying a sandbox, running commands and changing grants need
ownership, and otherwise return `UNAUTHORIZED`.

## Approvals

An approver receives `approval.request` for sandboxes it owns or observes, plus
any requests already waiting when it connects. Answer with `approval.respond`,
using `deny`, `deny_session`, `allow_once`, `allow_session` or `allow_always`.
With `allow_always`, `widen_to` can grant a folder pattern instead of one file.
`approval.list` returns the waiting requests and takes an optional `sandbox_id`.

## TypeScript client

The `@lowbox/client` package in `packages/lowbox-client` also builds profiles,
finds tool folders and checks paths against a profile.

```ts
import { buildProfile, LowboxClient } from "@lowbox/client";

const client = await LowboxClient.connect();
const workspace = process.cwd();
const profile = buildProfile({ workspace, workspaceAccess: "read-only" });
const { sandbox_id } = await client.sandboxCreate({ policy: JSON.stringify(profile), workspace });
const { stdout } = await client.runExec({ sandbox_id, argv: ["cmd.exe", "/c", "echo ok"], stdin: "pipe" });
await client.sandboxDestroy({ sandbox_id });
client.close();
```

`connect` does not start the broker. A Rust client is in `crates/lowbox-client`.
