import { describe, expect, test } from "bun:test";
import { harness } from "./harness.ts";

test("bash delegates to the built-in tool while inactive", async () => {
  const h = harness();
  const delegated: unknown[] = [];
  const invokeTool = async (params: unknown) => {
    delegated.push(params);
    return { content: [{ type: "text", text: "native" }] };
  };
  const result = await h.tool("bash", { command: "ls", async: true }, Object.assign(h.ctx, { invokeTool }));
  expect(result.content[0]!.text).toBe("native");
  expect(delegated).toEqual([{ command: "ls", async: true }]);
  expect(await h.emit("user_bash", { command: "ls", cwd: h.ctx.cwd })).toBeUndefined();
});

describe.skipIf(process.platform !== "win32")("active sandbox", () => {
  test("bash runs in the sandbox through cmd's own quoting", async () => {
    const h = harness();
    await h.command("start");
    const result = await h.tool("bash", { command: 'echo "a b"', cwd: "sub", timeout: 2 });
    expect(h.fake.named("runExec")).toEqual([
      {
        sandbox_id: "sb_1",
        command_line: '"C:\\Windows\\System32\\cmd.exe" /d /s /c "echo "a b""',
        cwd: `${h.ctx.cwd}\\sub`,
        stdin: "pipe",
        timeout_ms: 2000,
      },
    ]);
    expect(result.content[0]!.text).toBe("out\n[exit code: 2]");
    expect(result.details).toMatchObject({ exitCode: 2, timedOut: false });
  });

  test("other shells get argv", async () => {
    const h = harness({ shell: "powershell" });
    await h.command("start");
    await h.tool("bash", { command: "Get-Date" });
    const [params] = h.fake.named("runExec") as Array<{ argv: string[] }>;
    expect(params!.argv.slice(-2)).toEqual(["-Command", "Get-Date"]);
  });

  test("bash rejects cwd outside the workspace and unsupported job options", async () => {
    const h = harness();
    await h.command("start");
    await expect(h.tool("bash", { command: "x", cwd: ".." })).rejects.toThrow("inside the sandbox workspace");
    await expect(h.tool("bash", { command: "x", name: "svc" })).rejects.toThrow("not supported");
    expect(h.fake.named("runExec")).toEqual([]);
  });

  test("user ! commands run in the sandbox and user python is refused", async () => {
    const h = harness();
    await h.command("start");
    expect(await h.emit("user_bash", { command: "dir", cwd: h.ctx.cwd })).toMatchObject({
      result: { output: "out", exitCode: 2 },
    });
    expect(await h.emit("user_python", { code: "1" })).toMatchObject({ result: { exitCode: 1 } });
  });

  test("subagents are blocked and the context reaches the system prompt", async () => {
    const h = harness();
    expect(await h.emit("before_subagent_spawn")).toBeUndefined();
    await h.command("start");
    expect(await h.emit("before_subagent_spawn")).toMatchObject({ block: true });
    const start = await h.emit("before_agent_start", { systemPrompt: ["base"] });
    expect(start).toMatchObject({ systemPrompt: ["base", expect.stringContaining("Sandbox: sb_1")] });
  });

  test("autoStart blocks host tools while booting and shutdown destroys the sandbox", async () => {
    const h = harness({ autoStart: true });
    const gate = Promise.withResolvers<void>();
    const create = h.fake.client.sandboxCreate;
    h.fake.client.sandboxCreate = async (params) => {
      await gate.promise;
      return create(params);
    };
    h.emit("session_start");
    expect(h.toolCall("read", { path: "a" })?.reason).toContain("starting");
    const running = h.tool("bash", { command: "x" });
    gate.resolve();
    await running;
    await h.emit("session_shutdown");
    expect(h.fake.calls.map(([name]) => name)).toEqual(["sandboxCreate", "runExec", "sandboxDestroy", "close"]);
  });

  test("shutdown during startup destroys the sandbox that arrives late", async () => {
    const h = harness({ autoStart: true });
    const gate = Promise.withResolvers<void>();
    const create = h.fake.client.sandboxCreate;
    h.fake.client.sandboxCreate = async (params) => {
      await gate.promise;
      return create(params);
    };
    h.emit("session_start");
    const shutdown = h.emit("session_shutdown");
    gate.resolve();
    await shutdown;
    expect(h.fake.named("sandboxDestroy")).toHaveLength(1);
  });

  test("a failed autoStart fails closed until /lowbox off", async () => {
    const h = harness({ autoStart: true });
    h.fake.client.sandboxCreate = async () => {
      throw new Error("broker said no");
    };
    h.emit("session_start");
    await expect(h.tool("bash", { command: "x" })).rejects.toThrow("broker said no");
    expect(h.toolCall("read", { path: "a" })?.reason).toContain("broker said no");
    await h.command("off");
    expect(h.toolCall("eval", {})).toBeUndefined();
  });

  test("stop restores host tools", async () => {
    const h = harness();
    await h.command("start");
    await h.command("stop");
    expect(h.toolCall("eval", {})).toBeUndefined();
    expect(h.fake.named("sandboxDestroy")).toHaveLength(1);
  });

  test("desktop tools are offered only for a sandbox with its own session", async () => {
    const local = harness();
    await local.command("start");
    expect(local.activeTools()).toEqual(["bash"]);
    await expect(local.tool("sandbox_screenshot", {})).rejects.toThrow("its own desktop");

    const own = harness({ ownSession: true });
    await own.command("start");
    expect(own.activeTools()).toEqual(["bash", "sandbox_screenshot", "sandbox_computer"]);
    const result = await own.tool("sandbox_computer", { action: "click", x: 10.4, y: 20.6 });
    expect(own.fake.named("desktopInput")).toEqual([{ action: "click", sandbox_id: "sb_1", x: 10, y: 21 }]);
    expect(result.content[0]).toMatchObject({ type: "image", data: "cG5n" });
    await own.command("stop");
    expect(own.activeTools()).toEqual(["bash"]);
  });
});
