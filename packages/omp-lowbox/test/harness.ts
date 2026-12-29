/** Fakes for the OMP extension API and the lowbox client. */
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type { ApprovalRequestEvent, Notification } from "@lowbox/client";
import type { ExtensionAPI, ExtensionContext } from "@oh-my-pi/pi-coding-agent";
import * as zod from "@oh-my-pi/omptype/zod";
import { afterAll } from "bun:test";
import { createLowboxExtension, type LowboxDeps } from "../src/extension.ts";
import { DEFAULT_SETTINGS, type Settings } from "../src/settings.ts";
import type { LowboxClientLike } from "../src/types.ts";

export const workspace = mkdtempSync(path.join(tmpdir(), "lowbox-ext-"));
afterAll(() => rmSync(workspace, { recursive: true, force: true }));

export function fakeClient() {
  const calls: Array<[string, unknown]> = [];
  let notify: (n: Notification) => void = () => {};
  let created = 0;
  const record = <T>(name: string, value: T) => {
    calls.push([name, value]);
  };
  const client: LowboxClientLike = {
    closed: false,
    close: () => record("close", undefined),
    onNotification: (handler) => {
      notify = handler;
      return () => {};
    },
    sandboxCreate: async (params) => {
      record("sandboxCreate", params);
      return { sandbox_id: `sb_${++created}`, container_sid: "S-1", home: "C:\\home" };
    },
    sandboxDestroy: async (params) => record("sandboxDestroy", params),
    sandboxList: async () => [],
    runExec: async (params, options) => {
      record("runExec", params);
      options?.onOutput?.({ stream: "stdout", data: Buffer.from("out"), seq: 1 });
      const exit = { exec_id: "ex", code: 2, reason: "exited", cpu_ms: 0, peak_mem_mb: 0 };
      return { execId: "ex", exit, stdout: Buffer.from("out"), stderr: Buffer.alloc(0), output: Buffer.from("out") };
    },
    spawnExec: async () => {
      throw new Error("no sandbox process in this test");
    },
    grantList: async () => ({ session: [], always: [] }),
    approvalList: async () => ({ requests: [] }),
    approvalRespond: async (params) => record("approvalRespond", params),
    desktopScreenshot: async () => ({ data: "cG5n", width: 1024, height: 768, windows: [] }),
    desktopInput: async (params) => record("desktopInput", params),
  };
  return {
    client,
    calls,
    named: (name: string) => calls.filter(([n]) => n === name).map(([, value]) => value),
    notify: (method: string, params: unknown) => notify({ jsonrpc: "2.0", method, params }),
  };
}

export interface UiCall {
  kind: string;
  title: string;
  message?: string;
  options?: Array<{ label: string }>;
  dialog?: { timeout?: number; signal?: AbortSignal };
}

export function fakeContext(answers: { confirm?: boolean; select?: string } = {}) {
  const log: UiCall[] = [];
  const fake = {
    cwd: workspace,
    hasUI: true,
    sessionManager: { getSessionId: () => "0123456789abcdef" },
    ui: {
      confirm: async (title: string, message: string) => {
        log.push({ kind: "confirm", title, message });
        return answers.confirm ?? true;
      },
      select: async (title: string, options: Array<{ label: string }>, dialog: UiCall["dialog"]) => {
        log.push({ kind: "select", title, options, dialog });
        return answers.select;
      },
      notify: (message: string) => {
        log.push({ kind: "notify", title: message });
      },
      setStatus: () => {},
    },
  };
  // Only the members the plugin touches are implemented.
  const ctx = fake as unknown as ExtensionContext;
  return { ctx, fake, log };
}

interface FakeTool {
  approval: string;
  execute(
    id: string,
    params: object,
    signal: AbortSignal | undefined,
    onUpdate: undefined,
    ctx: ExtensionContext,
  ): Promise<{ content: Array<{ type?: string; text: string; data?: string }>; details: Record<string, unknown> }>;
}

interface FakeCommand {
  handler(args: string, ctx: ExtensionContext): Promise<void>;
}

type FakeHandler = (event: object, ctx: ExtensionContext) => unknown;

export function harness(
  over: Partial<Settings> = {},
  ctxAnswers: Parameters<typeof fakeContext>[0] = {},
  deps: (client: LowboxClientLike) => Partial<LowboxDeps> = () => ({}),
) {
  const fake = fakeClient();
  const tools = new Map<string, FakeTool>();
  const events = new Map<string, FakeHandler>();
  const commands = new Map<string, FakeCommand>();
  const settings: Settings = { ...DEFAULT_SETTINGS, tools: [], shell: "cmd", ...over };
  let activeTools = ["bash"];
  const api = {
    zod,
    getActiveTools: () => activeTools,
    setActiveTools: async (names: string[]) => {
      activeTools = names;
    },
    registerTool: (tool: FakeTool & { name: string }) => tools.set(tool.name, tool),
    on: (name: string, handler: FakeHandler) => events.set(name, handler),
    registerCommand: (name: string, command: FakeCommand) => commands.set(name, command),
  };
  // Only the registration surface the plugin uses is implemented.
  createLowboxExtension({
    connect: async () => fake.client,
    spawnBroker: async () => {},
    networkService: {
      query: async () => ({ directory: "C:\\Program Files\\lowbox", running: true, brokers: [] }),
      apply: async () => {},
    },
    complete: async () => "",
    loadSettings: () => settings,
    env: { SystemRoot: "C:\\Windows", PATH: "" },
    ...deps(fake.client),
  })(api as unknown as ExtensionAPI);
  const { ctx, log, fake: rawContext } = fakeContext(ctxAnswers);
  const emit = (name: string, event: object = {}) => events.get(name)!({ type: name, ...event }, ctx);
  return {
    fake,
    ctx,
    rawContext,
    log,
    tools,
    settings,
    emit,
    activeTools: () => activeTools,
    toolCall: (toolName: string, input: object) =>
      emit("tool_call", { toolCallId: "t", toolName, input }) as { block: boolean; reason: string } | undefined,
    tool: (name: string, params: object, toolCtx = ctx) =>
      tools.get(name)!.execute("t", params, undefined, undefined, toolCtx),
    command: (args: string) => commands.get("lowbox")!.handler(args, ctx),
  };
}

export function approvalRequest(over: Partial<ApprovalRequestEvent> = {}): ApprovalRequestEvent {
  return {
    request_id: "ap_1",
    sandbox_id: "sb_1",
    pid: 4,
    image: "cmd.exe",
    kind: "file",
    target: "D:\\data\\project\\file.txt",
    access: "read",
    deadline: new Date(Date.now() + 60_000).toISOString(),
    ...over,
  };
}
