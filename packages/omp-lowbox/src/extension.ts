import { existsSync } from "node:fs";
import path from "node:path";
import { setTimeout } from "node:timers/promises";
import {
  BrokerUnreachableError,
  type DesktopInputParams,
  type ScreenshotSource,
  guardNativePath,
  isOwnSessionHost,
  type HostKind,
  extractEditTargets,
  LowboxClient,
  LowboxError,
  normalizeDosPath,
  outputDecoder,
  pathInside,
  type RunExecResult,
  stripReadSelector,
} from "@lowbox/client";
import type { ExtensionAPI, ExtensionContext } from "@oh-my-pi/pi-coding-agent";
import { createApprovalController } from "./approval-ui.ts";
import { complete, type CompletionRequest, parseCompletionRequest } from "./completion.ts";
import { Kernel } from "./kernel.ts";
import {
  buildProfileFromDesignInput,
  buildProfileFromSettings,
  type BuiltProfile,
  type DesignInput,
  type ShellSpec,
} from "./profile-builder.ts";
import { loadSettings, type Settings } from "./settings.ts";
import { describePlan, networkService, type NetworkService, planNetworkService } from "./network-service.ts";
import { brokerPath, spawnBroker } from "./spawn.ts";
import type { LowboxClientLike } from "./types.ts";

export interface LowboxDeps {
  connect(options: {
    pipe?: string;
    clientName: string;
    wants: Array<"approve">;
    connectTimeoutMs?: number;
  }): Promise<LowboxClientLike>;
  spawnBroker(settings: Settings, env: NodeJS.ProcessEnv): Promise<void>;
  networkService: NetworkService;
  loadSettings(cwd: string): Settings;
  env: NodeJS.ProcessEnv;
  complete(request: CompletionRequest, ctx: ExtensionContext, signal: AbortSignal): Promise<unknown>;
}

interface ActiveSandbox {
  client: LowboxClientLike;
  sandboxId: string;
  home: string;
  workspace: string;
  built: BuiltProfile;
  /** Settings the sandbox was created (and confirmed) with. */
  settings: Settings;
  /** The Python process behind `sandbox_eval`, started by the first cell. */
  kernel?: Promise<Kernel>;
}

const GUARDED_TOOLS: Record<string, true> = {
  bash: true,
  read: true,
  write: true,
  edit: true,
  glob: true,
  grep: true,
  find: true,
  ask: true,
  todo: true,
  wait: true,
  yield: true,
  goal: true,
  think: true,
  lowbox_design_sandbox: true,
  sandbox_screenshot: true,
  sandbox_computer: true,
  sandbox_eval: true,
};

/** Registered inactive; offered only while the sandbox has a desktop of its own to look at. */
const DESKTOP_TOOLS = ["sandbox_screenshot", "sandbox_computer"];
const EVAL_TOOL = "sandbox_eval";
const DEFAULT_CELL_TIMEOUT_S = 30;
/** Model requests one cell may make, so a loop cannot run up a bill. */
const MAX_CALLS_PER_CELL = 20;
/** Time for a program to react to input before the follow-up screenshot. */
const SETTLE_MS = 500;

const COMMANDS = ["status", "start", "stop", "off", "list", "grants", "approvals", "help"];
const OUTPUT_LIMIT = 50_000;
const SUBAGENT_REASON = "lowbox sandbox active: subagents run on the host and are disabled";

function hostOf(sandbox: ActiveSandbox): HostKind {
  return sandbox.built.profile.host.kind ?? "local";
}

function accessOf(sandbox: ActiveSandbox): "read-only" | "read-write" {
  return sandbox.built.profile.filesystem.write.includes("${WORKSPACE}/**") ? "read-write" : "read-only";
}

function hasDesktop(sandbox: ActiveSandbox): boolean {
  return isOwnSessionHost(hostOf(sandbox)) && sandbox.built.profile.ui.desktop === "inherit";
}

async function look(sandbox: ActiveSandbox, source?: ScreenshotSource) {
  const shot = await sandbox.client.desktopScreenshot(sandbox.sandboxId, source);
  const windows = shot.windows.map(
    (w) => `${w.focused ? "* " : "- "}"${w.title}" at ${w.x},${w.y} size ${w.width}x${w.height}${w.gpu ? ` (GPU frames: ${w.gpu})` : ""}`,
  );
  const text = `Screen ${shot.width}x${shot.height}. Sandbox windows (* has keyboard focus):\n${windows.join("\n") || "(none)"}${(shot.notes ?? []).map((note) => `\n\nNote: ${note}`).join("")}`;
  return {
    content: [
      { type: "image" as const, data: shot.data, mimeType: "image/png" },
      { type: "text" as const, text },
    ],
    details: { width: shot.width, height: shot.height, windows: shot.windows },
  };
}

function commandParams(shell: ShellSpec, command: string): { argv: string[] } | { command_line: string } {
  // cmd.exe does not understand CommandLineToArgvW escaping, so pass its command line verbatim.
  if (shell.kind === "cmd") return { command_line: `"${shell.executable}" ${shell.args.join(" ")} "${command}"` };
  return { argv: [shell.executable, ...shell.args, command] };
}

/** Keeps the tail of a long transcript. */
function tail() {
  let text = "";
  let dropped = false;
  return {
    append(chunk: string) {
      text += chunk;
      if (text.length > OUTPUT_LIMIT) {
        text = text.slice(-OUTPUT_LIMIT);
        dropped = true;
      }
    },
    get truncated() {
      return dropped;
    },
    toString: () => (dropped ? `[earlier output truncated]\n${text}` : text),
  };
}

interface Executed {
  result: RunExecResult;
  output: string;
  truncated: boolean;
  wallTimeMs: number;
}

async function execute(
  sandbox: ActiveSandbox,
  command: string,
  options: { cwd?: string; timeoutSeconds?: number; pty?: boolean; signal?: AbortSignal; onText?: (text: string) => void },
): Promise<Executed> {
  const cwd = options.cwd ? normalizeDosPath(options.cwd, sandbox.workspace) : sandbox.workspace;
  if (!pathInside(sandbox.workspace, cwd)) throw new LowboxError("lowbox cwd must be inside the sandbox workspace");
  const started = Date.now();
  const transcript = tail();
  const decode = outputDecoder();
  const timeout = options.timeoutSeconds;
  const result = await sandbox.client.runExec(
    {
      sandbox_id: sandbox.sandboxId,
      ...commandParams(sandbox.built.shell, command),
      cwd,
      stdin: "pipe",
      ...(options.pty ? { pty: { cols: 120, rows: 30 } } : {}),
      ...(timeout && timeout > 0 ? { timeout_ms: Math.round(timeout * 1000) } : {}),
    },
    {
      signal: options.signal,
      onOutput: (chunk) => {
        transcript.append(decode(chunk));
        options.onText?.(transcript.toString());
      },
    },
  );
  return { result, output: transcript.toString(), truncated: transcript.truncated, wallTimeMs: Date.now() - started };
}

function contextPrompt(sandbox: ActiveSandbox): string {
  const { profile, shell } = sandbox.built;
  return [
    "A lowbox sandbox is active.",
    `Sandbox: ${sandbox.sandboxId}; host: ${hostOf(sandbox)}; workspace: ${sandbox.workspace} (${accessOf(sandbox)}); shell: ${shell.kind}.`,
    `Read roots: ${profile.filesystem.read.join(", ")}. Write roots: ${profile.filesystem.write.join(", ")}.`,
    `Network: ${profile.network.mode}. Desktop: ${profile.ui.desktop}${profile.ui.desktop === "none" ? " (own session)" : ""}.`,
    ...(shell.busybox
      ? [
          "The shell is busybox sh, with its own grep, sed, awk, find and so on. It has pipes, heredocs, [[ ]] and pipefail, " +
            "but no arrays and no {1..3}; grep has no --include, so use find with xargs. " +
            "Write paths as C:/dir, not /c/dir, and separate PATH entries with ;.",
        ]
      : []),
    ...(shell.kind === "bash"
      ? []
      : [`Despite its name, \`bash\` takes ${shell.kind === "cmd" ? "cmd.exe" : "PowerShell"} syntax here.`]),
    ...(profile.sandbox.tier === "restricted"
      ? []
      : ["Git Bash and other MSYS or Cygwin programs (sh, and Git's grep, sed, awk) cannot start in this sandbox."]),
    "`bash` runs inside lowbox. Native file tools only reach the workspace; other host tools are blocked.",
    "For paths outside the workspace use `bash`, so lowbox can ask the user for approval.",
    'Launch GUI apps detached (cmd /c start "" <exe> ...); they run in the sandbox session/desktop.',
    ...(hasDesktop(sandbox)
      ? ["Use sandbox_screenshot to see them and sandbox_computer to control them; the user cannot see that screen."]
      : []),
    ...(sandbox.built.python
      ? ["Use sandbox_eval to run Python inside the sandbox; variables persist between calls."]
      : []),
  ].join("\n");
}

export function createLowboxExtension(overrides: Partial<LowboxDeps> = {}) {
  return (pi: ExtensionAPI): void => {
    const deps: LowboxDeps = {
      connect: (options) => LowboxClient.connect(options),
      spawnBroker,
      networkService,
      complete,
      loadSettings: (cwd) => loadSettings({ cwd, agentDir: pi.pi.getAgentDir() }),
      env: process.env,
      ...overrides,
    };

    let client: LowboxClientLike | undefined;
    let active: ActiveSandbox | undefined;
    let starting: Promise<unknown> | undefined;
    let startedAt = 0;
    let startupError: string | undefined;
    let disabled = false;
    let shuttingDown = false;
    let uiContext: ExtensionContext | undefined;
    let loaded: Settings | undefined;

    const approval = createApprovalController({
      getClient: () => client,
      getSandboxId: () => active?.sandboxId,
      getContext: () => uiContext,
      settings: () => active?.settings ?? loaded ?? deps.loadSettings(uiContext?.cwd ?? process.cwd()),
    });

    const failClosed = () => (startupError && !disabled ? startupError : undefined);
    const engaged = () => !!(active || starting || failClosed());
    const allowedHostTools = () => (active?.settings ?? loaded)?.allowHostTools ?? [];

    async function ensureClient(settings: Settings): Promise<LowboxClientLike> {
      if (client && !client.closed) return client;
      const options = {
        pipe: settings.lowboxPipe || undefined,
        clientName: "omp-lowbox",
        wants: ["approve" as const],
      };
      try {
        client = await deps.connect(options);
      } catch (error) {
        if (!settings.autoSpawn || !(error instanceof BrokerUnreachableError)) throw error;
        await deps.spawnBroker(settings, deps.env);
        // A starting broker first recovers its ACL journal.
        client = await deps.connect({ ...options, connectTimeoutMs: 15_000 });
      }
      client.onNotification((n) => approval.handleNotification(n));
      return client;
    }

    /** Offers the tools that only make sense for the active sandbox. */
    async function offerSandboxTools(sandbox: ActiveSandbox | undefined): Promise<void> {
      const optional = [...DESKTOP_TOOLS, EVAL_TOOL];
      const offered = [
        ...(sandbox && hasDesktop(sandbox) ? DESKTOP_TOOLS : []),
        ...(sandbox?.built.python ? [EVAL_TOOL] : []),
      ];
      await pi.setActiveTools([...pi.getActiveTools().filter((name) => !optional.includes(name)), ...offered]);
    }

    function setStatus(ctx: ExtensionContext): void {
      ctx.ui.setStatus("lowbox", active ? `lowbox: ${active.sandboxId} (${accessOf(active)})` : "lowbox: off");
    }

    async function destroy(sandbox: ActiveSandbox, ctx: ExtensionContext): Promise<void> {
      try {
        await sandbox.client.sandboxDestroy({ sandbox_id: sandbox.sandboxId, keep_home: sandbox.settings.keepHome });
      } catch (error) {
        ctx.ui.notify(`lowbox: failed to destroy ${sandbox.sandboxId}: ${String(error)}`, "error");
      }
    }

    /**
     * Has the user approve whatever `filtered` networking still lacks. Returns the
     * settings to connect with: the network service dictates which broker runs.
     */
    async function ensureNetworkService(built: BuiltProfile, settings: Settings, ctx: ExtensionContext): Promise<Settings> {
      const { network, sandbox, host } = built.profile;
      const onHost = host.kind === undefined || host.kind === "local" || host.kind === "mxc-session";
      if (network.mode !== "filtered" || sandbox.tier === "restricted" || !onHost) return settings;
      let state = await deps.networkService.query();
      const plan = planNetworkService(state);
      if (plan) {
        const { title, message } = describePlan(plan);
        if (plan.restart && !settings.autoSpawn) {
          throw new LowboxError(`${message}\nautoSpawn is off, so stop lowboxd and start that one yourself`);
        }
        if (!ctx.hasUI) throw new LowboxError(`${message}\nRun /lowbox start in an interactive omp session to set it up`);
        if (!(await ctx.ui.confirm(title, message))) {
          throw new LowboxError('cancelled; "filtered" networking needs the lowbox-priv service');
        }
        await deps.networkService.apply(plan, path.win32.dirname(brokerPath(settings, deps.env)));
        if (plan.restart) {
          client?.close();
          client = undefined;
        }
        state = await deps.networkService.query();
        if (!state.directory || !state.running) throw new LowboxError("the lowbox-priv service did not start");
      }
      return { ...settings, lowboxdPath: path.win32.join(state.directory!, "lowboxd.exe") };
    }

    async function createSandbox(built: BuiltProfile, settings: Settings, ctx: ExtensionContext): Promise<ActiveSandbox> {
      const connected = await ensureClient(await ensureNetworkService(built, settings, ctx));
      const created = await connected.sandboxCreate({
        policy: JSON.stringify(built.profile),
        workspace: ctx.cwd,
        name: built.profile.sandbox.name,
      });
      const next: ActiveSandbox = {
        client: connected,
        sandboxId: created.sandbox_id,
        home: created.home,
        workspace: normalizeDosPath(ctx.cwd, ctx.cwd),
        built,
        settings,
      };
      if (shuttingDown) {
        await destroy(next, ctx);
        throw new LowboxError("the session shut down while the sandbox was starting");
      }
      const old = active;
      active = next;
      startupError = undefined;
      disabled = false;
      setStatus(ctx);
      await offerSandboxTools(next);
      if (old) await destroy(old, ctx);
      approval.syncPending().catch((error) => ctx.ui.notify(`lowbox: ${String(error)}`, "warning"));
      return next;
    }

    /** Create while marking startup, so host tools are blocked until the sandbox is up. */
    function startSandbox(built: BuiltProfile, settings: Settings, ctx: ExtensionContext): Promise<ActiveSandbox> {
      const promise = createSandbox(built, settings, ctx);
      if (!active) {
        const marker: Promise<unknown> = promise
          .catch(() => {})
          .finally(() => {
            if (starting === marker) starting = undefined;
          });
        starting = marker;
        startedAt = Date.now();
      }
      return promise;
    }

    const buildContext = (ctx: ExtensionContext) => ({ cwd: ctx.cwd, env: deps.env });
    const sessionName = (ctx: ExtensionContext) => `lowbox-${ctx.sessionManager.getSessionId().slice(0, 8)}`;

    pi.registerTool({
      name: "bash",
      label: "Bash",
      description:
        "Run a shell command. While a lowbox sandbox is active it runs inside the sandbox; `async`, `name` and `ready` are then unavailable.",
      approval: "exec",
      loadMode: "essential",
      parameters: pi.zod
        .object({
          command: pi.zod.string(),
          timeout: pi.zod.number().optional(),
          cwd: pi.zod.string().optional(),
          name: pi.zod.string().optional(),
          ready: pi.zod.unknown().optional(),
          async: pi.zod.boolean().optional(),
          pty: pi.zod.boolean().optional(),
        })
        .passthrough(),
      async execute(_toolCallId, params, signal, onUpdate, ctx) {
        uiContext = ctx;
        if (starting) await starting;
        const failure = failClosed();
        if (!active) {
          if (failure) throw new LowboxError(`lowbox autoStart failed: ${failure}; fix lowbox or run /lowbox off`);
          if (!ctx.invokeTool) throw new LowboxError("this omp version cannot delegate to the built-in bash tool");
          return ctx.invokeTool(params, { signal, onUpdate });
        }
        if (params.async || params.name || params.ready) {
          throw new LowboxError("async, name and ready are not supported inside the lowbox sandbox");
        }
        void approval.pump();
        const run = await execute(active, params.command, {
          cwd: params.cwd,
          timeoutSeconds: params.timeout,
          pty: params.pty,
          signal,
          onText: (text) =>
            onUpdate?.({ content: [{ type: "text", text }], details: { exitCode: undefined, timedOut: false } }),
        });
        if (signal?.aborted) throw new LowboxError("lowbox command aborted");
        const { exit } = run.result;
        let text = run.output || "(no output)";
        if (exit.code !== 0) text += `\n[exit code: ${exit.code}]`;
        if (exit.reason === "timeout") text += "\n[timed out]";
        return {
          content: [{ type: "text" as const, text }],
          details: { exitCode: exit.code, timedOut: exit.reason === "timeout", wallTimeMs: run.wallTimeMs },
        };
      },
    });

    const z = pi.zod;
    const strings = () => z.array(z.string()).optional();
    const choice = <const T extends string>(...values: [T, ...T[]]) => z.enum(values).optional();

    pi.registerTool({
      name: "lowbox_design_sandbox",
      label: "Design sandbox",
      description:
        "Propose a lowbox sandbox for this session. The user sees every setting and must confirm before it is created. " +
        "Omitted fields use the configured defaults. The workspace is always the session cwd; " +
        "shell auto picks busybox sh if installed, else cmd. tools are presets (git, es, godot, node, python, cargo); read/write are extra roots such as C:/Tools/**. " +
        "Use ownSession for GUI applications.",
      approval: "write",
      loadMode: "essential",
      parameters: z.object({
        rationale: z.string(),
        workspace: z.string().optional(),
        name: z.string().optional(),
        host: choice("local", "mxc-session", "windows-sandbox", "windows-container"),
        isolation: choice("default", "process", "hyperv"),
        image: z.string().optional(),
        tier: choice("appcontainer", "lpac", "restricted"),
        workspaceAccess: choice("read-only", "read-write"),
        tools: strings(),
        read: strings(),
        write: strings(),
        deny: strings(),
        registryRead: strings(),
        registryWrite: strings(),
        registryDeny: strings(),
        networkMode: choice("none", "filtered", "full"),
        networkAllow: strings(),
        desktop: choice("inherit", "private", "none"),
        ownSession: z.boolean().optional(),
        approvalTimeoutMs: z.number().optional(),
        timeoutMs: z.number().optional(),
        shell: choice("auto", "cmd", "powershell", "bash"),
        shellPath: z.string().optional(),
      }),
      async execute(_toolCallId, params, signal, _onUpdate, ctx) {
        uiContext = ctx;
        if (!ctx.hasUI) {
          throw new LowboxError("lowbox_design_sandbox requires an interactive OMP session to confirm the sandbox settings");
        }
        if (starting) await starting;
        const cancelled = {
          content: [{ type: "text" as const, text: "Sandbox creation cancelled; no sandbox was created." }],
          details: { created: false, cancelled: true },
        };
        if (
          active &&
          !(await ctx.ui.confirm(
            "Replace active lowbox sandbox?",
            "A new sandbox will be created; the current sandbox will be destroyed after creation succeeds.",
            { signal },
          ))
        ) {
          return cancelled;
        }
        const settings = deps.loadSettings(ctx.cwd);
        const built = buildProfileFromDesignInput(params as DesignInput, settings, buildContext(ctx), sessionName(ctx));
        if (!(await ctx.ui.confirm("Create lowbox sandbox?", built.summary, { signal }))) return cancelled;
        const sandbox = await startSandbox(built, settings, ctx);
        return {
          content: [
            {
              type: "text" as const,
              text: `Created lowbox sandbox ${sandbox.sandboxId} (host ${hostOf(sandbox)})\nWorkspace: ${sandbox.workspace}\nHome: ${sandbox.home}\n${built.summary}`,
            },
          ],
          details: { created: true, sandboxId: sandbox.sandboxId, profile: built.profile },
        };
      },
    });

    const desktopSandbox = async (ctx: ExtensionContext) => {
      uiContext = ctx;
      if (starting) await starting;
      if (!active || !hasDesktop(active)) {
        throw new LowboxError("no sandbox with its own desktop is active (enable ownSession, then /lowbox start)");
      }
      return active;
    };

    pi.registerTool({
      name: "sandbox_screenshot",
      label: "Sandbox screenshot",
      description:
        "Screenshot of the sandbox's own session, with the positions of its windows. " +
        "That session has no compositor, so the picture is put together from the sandbox's windows: " +
        "what each paints through GDI, with the frames GPU programs (OpenGL, D3D9, D3D11, D3D12, Vulkan) present on top. " +
        "source gdi or gpu shows only one of the two.",
      approval: "read",
      loadMode: "essential",
      defaultInactive: true,
      parameters: z.object({ source: z.enum(["composed", "gdi", "gpu"]).optional() }),
      async execute(_toolCallId, params, _signal, _onUpdate, ctx) {
        return look(await desktopSandbox(ctx), (params as { source?: ScreenshotSource }).source);
      },
    });

    pi.registerTool({
      name: "sandbox_computer",
      label: "Sandbox computer",
      description:
        "Mouse and keyboard for programs running in the sandbox's own session, then a screenshot. " +
        "Coordinates are screenshot pixels. click, double_click, move and scroll take x,y; drag also to_x,to_y; " +
        "scroll takes delta in wheel notches (positive is up); type takes text; key takes keys such as ctrl+s or f5. " +
        "Input only reaches windows of this sandbox; click one before typing.",
      approval: "exec",
      loadMode: "essential",
      defaultInactive: true,
      parameters: z.object({
        action: z.enum(["move", "click", "double_click", "drag", "scroll", "type", "key"]),
        x: z.number().optional(),
        y: z.number().optional(),
        to_x: z.number().optional(),
        to_y: z.number().optional(),
        button: choice("left", "right", "middle"),
        delta: z.number().optional(),
        text: z.string().optional(),
        keys: z.string().optional(),
      }),
      async execute(_toolCallId, params, signal, _onUpdate, ctx) {
        const sandbox = await desktopSandbox(ctx);
        const round = (value: number | undefined) => (value === undefined ? undefined : Math.round(value));
        const { x, y, to_x, to_y, delta, ...rest } = params as Omit<DesktopInputParams, "sandbox_id">;
        await sandbox.client.desktopInput({
          ...rest,
          sandbox_id: sandbox.sandboxId,
          x: round(x),
          y: round(y),
          to_x: round(to_x),
          to_y: round(to_y),
          delta: round(delta),
        });
        await setTimeout(SETTLE_MS, undefined, { signal });
        return look(sandbox);
      },
    });

    pi.registerTool({
      name: EVAL_TOOL,
      label: "Sandbox eval",
      description:
        "Run a Python cell inside the lowbox sandbox. Variables, imports and functions persist between calls, " +
        "top-level await works, and the last expression is printed. Files and programs are reached with ordinary Python. " +
        "Helpers: completion(prompt, model='smol'|'default'|'slow', system=None, schema=None) asks a model; " +
        "judge(value, question) returns a bool; display(value) shows a PIL image, PNG/JPEG bytes or image path. " +
        "omp's eval helpers (tool.*, agent, browser) do not exist here. For a browser (needs the playwright package): " +
        "b = launch_browser(); page = b.new_page(); page.goto(url); display(page.screenshot()). " +
        "It is a headless Chromium inside the sandbox, so the profile's network rules apply; use Playwright's sync API. " +
        "timeout is in seconds (default 30); exceeding it, or reset, discards all variables.",
      approval: "exec",
      loadMode: "essential",
      defaultInactive: true,
      parameters: z.object({
        code: z.string(),
        timeout: z.number().optional(),
        reset: z.boolean().optional(),
      }),
      async execute(_toolCallId, params, signal, onUpdate, ctx) {
        uiContext = ctx;
        if (starting) await starting;
        const sandbox = active;
        if (!sandbox) throw new LowboxError("no lowbox sandbox is active; run /lowbox start");
        const python = sandbox.built.python;
        if (!python) {
          throw new LowboxError("sandbox_eval found no Python 3.8+ that sandboxes can read; set pythonPath");
        }
        const { code, timeout, reset } = params as { code: string; timeout?: number; reset?: boolean };
        let kernel = await sandbox.kernel?.catch(() => undefined);
        if (reset) await kernel?.kill();
        if (!kernel || kernel.dead) {
          sandbox.kernel = Kernel.start(sandbox.client, sandbox.sandboxId, python, sandbox.workspace);
          kernel = await sandbox.kernel;
        }
        void approval.pump();
        const transcript = tail();
        let calls = 0;
        const result = await kernel.run(code, {
          signal,
          timeoutMs: Math.round((timeout && timeout > 0 ? timeout : DEFAULT_CELL_TIMEOUT_S) * 1000),
          onText: (chunk) => {
            transcript.append(chunk);
            onUpdate?.({ content: [{ type: "text", text: transcript.toString() }], details: { failed: false } });
          },
          onCall: async (method, args, cancelled) => {
            if (method !== "completion") throw new LowboxError(`unknown helper: ${method}`);
            if (++calls > MAX_CALLS_PER_CELL) {
              throw new LowboxError(`a cell may make at most ${MAX_CALLS_PER_CELL} model requests`);
            }
            return deps.complete(parseCompletionRequest(args), ctx, cancelled);
          },
        });
        let text = transcript.toString() || (result.images.length ? "" : "(no output)");
        if (result.failed) text += "\n[cell failed]";
        return {
          content: [{ type: "text" as const, text }, ...result.images],
          details: { failed: result.failed },
          ...(result.failed ? { isError: true } : {}),
        };
      },
    });

    pi.on("tool_call", (event, ctx) => {
      uiContext = ctx;
      if (!engaged()) return;
      if (!active) {
        if (starting) return { block: true, reason: "lowbox sandbox is starting; wait for /lowbox status" };
        return { block: true, reason: `lowbox autoStart failed: ${startupError}; run /lowbox off to use host tools` };
      }
      const name = event.toolName;
      if (!Object.hasOwn(GUARDED_TOOLS, name)) {
        if (allowedHostTools().includes(name)) return;
        return {
          block: true,
          reason: `lowbox sandbox active: tool "${name}" runs on the host and is disabled; use bash inside the sandbox or /lowbox stop`,
        };
      }
      const sandbox = active;
      const input: Record<string, unknown> = { ...event.input };
      const check = (value: unknown, access: "read" | "write"): string | undefined => {
        if (typeof value !== "string") return "lowbox could not determine the target path";
        if (access === "read" && /^(local|skill):\/\//i.test(value)) return;
        if (access === "write" && /^local:\/\//i.test(value)) return;
        const verdict = guardNativePath(sandbox.built.profile, sandbox.workspace, value, access, deps.env);
        return verdict.allowed ? undefined : `lowbox: ${verdict.reason}`;
      };
      /** Search tools split one string into several paths on `;`, `,` or whitespace. */
      const checkSearch = (value: unknown): string | undefined => {
        if (typeof value !== "string") return check(value, "read");
        const stripped = stripReadSelector(value);
        if (stripped === null) return `lowbox: unsupported URL: ${value}`;
        const workspace = sandbox.workspace.replaceAll("\\", "/");
        // A workspace path containing spaces must not be torn apart by the split below.
        const slashed = stripped.replaceAll("\\", "/");
        const local = slashed.toLowerCase().startsWith(`${workspace.toLowerCase()}/`)
          ? `./${slashed.slice(workspace.length + 1)}`
          : slashed;
        // The tools keep an existing literal path whole.
        if (existsSync(path.win32.resolve(sandbox.workspace, local))) return check(local, "read");
        for (const part of splitPathList(local)) {
          if (!part || part.startsWith("!")) continue;
          const partPath = stripReadSelector(part);
          if (partPath === null) return `lowbox: unsupported URL: ${part}`;
          const problem = check(partPath, "read");
          if (problem) return problem;
        }
        return;
      };
      let problem: string | undefined;
      try {
        if (name === "read") {
          problem = checkSearch(input.path);
        } else if (name === "write") {
          const target = typeof input.path === "string" ? input.path.replace(/^\[(.+?)(#[0-9A-Za-z]+)?\]$/, "$1") : input.path;
          problem = check(target, "write");
        } else if (name === "edit") {
          const targets = extractEditTargets(input);
          if (!targets.length) problem = "lowbox could not determine which files the edit touches";
          for (const target of targets) problem ??= check(target, "write");
        } else if (name === "glob" || name === "grep" || name === "find") {
          const values = [input.path, input.paths].flat().filter((value) => value !== undefined && value !== "");
          for (const value of values.length ? values : ["."]) problem ??= checkSearch(value);
        }
      } catch (error) {
        problem = `lowbox: ${String(error)}`;
      }
      if (problem) return { block: true, reason: problem };
    });

    pi.on("before_subagent_spawn", () => {
      if (engaged() && !allowedHostTools().includes("task")) return { block: true, reason: SUBAGENT_REASON };
    });

    pi.on("user_bash", async (event, ctx) => {
      uiContext = ctx;
      if (starting) await starting;
      const reply = (output: string, exitCode: number, timedOut = false, truncated = false) => {
        const bytes = Buffer.byteLength(output);
        const lines = output.split("\n").length;
        return {
          result: {
            output,
            exitCode,
            cancelled: false,
            timedOut,
            truncated,
            totalLines: lines,
            totalBytes: bytes,
            outputLines: lines,
            outputBytes: bytes,
          },
        };
      };
      if (!active) {
        const failure = failClosed();
        return failure ? reply(`lowbox autoStart failed: ${failure}; run /lowbox off`, 1) : undefined;
      }
      try {
        // `!` follows the host shell's cwd; outside the workspace the sandbox starts at its root.
        const cwd = pathInside(active.workspace, event.cwd) ? event.cwd : undefined;
        const run = await execute(active, event.command, { cwd });
        return reply(run.output, run.result.exit.code, run.result.exit.reason === "timeout", run.truncated);
      } catch (error) {
        return reply(String(error), 1);
      }
    });

    pi.on("user_python", () => {
      if (!engaged()) return;
      const output = "lowbox sandbox active: user Python execution is disabled";
      return {
        result: {
          output,
          exitCode: 1,
          cancelled: false,
          truncated: false,
          totalLines: 1,
          totalBytes: output.length,
          outputLines: 1,
          outputBytes: output.length,
          displayOutputs: [],
          stdinRequested: false,
        },
      };
    });

    pi.on("before_agent_start", async (event, ctx) => {
      uiContext = ctx;
      if (starting) await starting;
      if (!active) return;
      const content = contextPrompt(active);
      return {
        systemPrompt: [...event.systemPrompt, content],
        message: { customType: "lowbox-context", display: false, content },
      };
    });

    pi.on("session_start", (_event, ctx) => {
      uiContext = ctx;
      shuttingDown = false;
      loaded = deps.loadSettings(ctx.cwd);
      setStatus(ctx);
      if (!loaded.autoStart || disabled || active || starting) return;
      const settings = loaded;
      const fail = (error: unknown) => {
        startupError = String(error);
        ctx.ui.notify(`lowbox autoStart failed: ${startupError}`, "error");
      };
      try {
        const built = buildProfileFromSettings(settings, buildContext(ctx), sessionName(ctx));
        // Not awaited: a guest boot must not hold the extension handler open.
        startSandbox(built, settings, ctx).catch(fail);
      } catch (error) {
        fail(error);
      }
    });

    pi.on("session_shutdown", async (_event, ctx) => {
      shuttingDown = true;
      approval.dispose();
      if (starting) await starting;
      if (active) await destroy(active, ctx);
      active = undefined;
      client?.close();
      client = undefined;
      ctx.ui.setStatus("lowbox", undefined);
    });

    pi.registerCommand("lowbox", {
      description: "Manage the lowbox sandbox",
      getArgumentCompletions: (prefix) =>
        COMMANDS.filter((command) => command.startsWith(prefix)).map((command) => ({ value: command, label: command })),
      async handler(args, ctx) {
        uiContext = ctx;
        const command = args.trim() || "status";
        const say = (message: string) => ctx.ui.notify(message, "info");
        try {
          if (command === "status") {
            if (!active) {
              say(starting ? `lowbox sandbox is starting (${Math.round((Date.now() - startedAt) / 1000)}s so far). It sets permissions on every file in the workspace, so large folders take minutes.` : `No active lowbox sandbox.${failClosed() ? ` autoStart failed: ${startupError}` : ""}`);
              return;
            }
            const pending = (await active.client.approvalList(active.sandboxId)).requests.length;
            say(
              `lowbox ${active.sandboxId}: host ${hostOf(active)}, workspace ${active.workspace} (${accessOf(active)}), shell ${active.built.shell.kind}, ${pending} pending approval(s)`,
            );
          } else if (command === "start") {
            if (starting) await starting;
            const settings = deps.loadSettings(ctx.cwd);
            const built = buildProfileFromSettings(settings, buildContext(ctx), sessionName(ctx));
            if (!(await ctx.ui.confirm("Create lowbox sandbox?", built.summary))) {
              say("lowbox: cancelled; no sandbox was created.");
              return;
            }
            const sandbox = await startSandbox(built, settings, ctx);
            say(`lowbox sandbox ${sandbox.sandboxId} is active.`);
          } else if (command === "stop" || command === "off") {
            if (starting) await starting;
            const stopped = active;
            // Drop it even if destroy reports an error: the broker removes a sandbox before reporting cleanup failures.
            if (stopped) await destroy(stopped, ctx);
            active = undefined;
            approval.dispose();
            await offerSandboxTools(undefined);
            startupError = undefined;
            if (command === "off") disabled = true;
            setStatus(ctx);
            say(stopped ? `lowbox sandbox ${stopped.sandboxId} stopped; host tools are available.` : "No active lowbox sandbox.");
          } else if (command === "list") {
            const connected = await ensureClient(active?.settings ?? deps.loadSettings(ctx.cwd));
            const sandboxes = await connected.sandboxList();
            say(
              sandboxes.map((s) => `${s.sandbox_id} ${s.name} ${s.host} ${s.state} ${s.workspace}`).join("\n") ||
                "No sandboxes.",
            );
          } else if (command === "grants" || command === "approvals") {
            if (!active) {
              say("No active lowbox sandbox.");
              return;
            }
            if (command === "grants") {
              const grants = await active.client.grantList(active.sandboxId);
              say(
                [...grants.session, ...grants.always]
                  .map((g) => `${g.scope} ${g.kind} ${g.access} ${g.target}`)
                  .join("\n") || "No grants.",
              );
            } else {
              const { requests } = await active.client.approvalList(active.sandboxId);
              say(requests.map((r) => `${r.request_id} ${r.kind} ${r.access} ${r.target}`).join("\n") || "No pending approvals.");
              await approval.syncPending();
            }
          } else {
            say(`/lowbox ${COMMANDS.join(" | ")}`);
          }
        } catch (error) {
          ctx.ui.notify(`lowbox: ${error instanceof Error ? error.message : String(error)}`, "error");
        }
      },
    });
  };
}

/** Split like omp's delimited path lists: on `;`, `,` and whitespace outside braces. */
function splitPathList(value: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < value.length; i++) {
    const ch = value[i]!;
    if (ch === "{") depth++;
    else if (ch === "}") depth--;
    else if (depth <= 0 && /[;,\s]/.test(ch)) {
      parts.push(value.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(value.slice(start));
  return parts;
}

export default createLowboxExtension();
