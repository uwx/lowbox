import { copyFileSync, mkdirSync } from "node:fs";
import path from "node:path";
import {
  buildProfile,
  type DesktopMode,
  findPythons,
  type HostKind,
  installRoot,
  isFile,
  isOwnSessionHost,
  type Isolation,
  lookupEnv,
  LowboxError,
  type LowboxProfile,
  type NetworkMode,
  normalizeDosPath,
  pathDirectories,
  renderProfileSummary,
  resolveToolPresets,
  sandboxCanRead,
  type Tier,
  validateProfile,
  type WorkspaceAccess,
} from "@lowbox/client";
import type { Settings, ShellSetting } from "./settings.ts";

const win = path.win32;

export interface ShellSpec {
  kind: "cmd" | "powershell" | "bash";
  executable: string;
  args: string[];
  /** `bash` is busybox's shell, which lacks some of its features. */
  busybox?: boolean;
}

export interface BuildContext {
  cwd: string;
  env: NodeJS.ProcessEnv;
}

export interface BuiltProfile {
  profile: LowboxProfile;
  shell: ShellSpec;
  summary: string;
  /** Interpreter behind `sandbox_eval`; without one the tool is not offered. */
  python?: string;
}

/** Arguments of `lowbox_design_sandbox`; every field overlays the settings default. */
export interface DesignInput {
  rationale: string;
  workspace?: string;
  name?: string;
  host?: HostKind;
  isolation?: Isolation;
  image?: string;
  tier?: Tier;
  workspaceAccess?: WorkspaceAccess;
  tools?: string[];
  read?: string[];
  write?: string[];
  deny?: string[];
  registryRead?: string[];
  registryWrite?: string[];
  registryDeny?: string[];
  networkMode?: NetworkMode;
  networkAllow?: string[];
  desktop?: DesktopMode;
  ownSession?: boolean;
  approvalTimeoutMs?: number;
  timeoutMs?: number;
  shell?: ShellSetting;
  shellPath?: string;
}

/**
 * Sandboxed code must not be able to edit the project's omp settings or
 * extensions, which the host process trusts.
 */
const PROTECTED_PROJECT_DENY = "${WORKSPACE}/.omp/**";

const SHELL_ARGS: Record<ShellSpec["kind"], string[]> = {
  cmd: ["/d", "/s", "/c"],
  powershell: ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"],
  bash: ["-c"],
};

function findBash(env: NodeJS.ProcessEnv, preferred: string | undefined): string | undefined {
  if (preferred) return preferred;
  const programFiles = lookupEnv(env, "ProgramFiles");
  // System32 and WindowsApps `bash.exe` are WSL launchers, not a shell usable in a sandbox.
  const candidates = [
    ...(programFiles ? [win.join(programFiles, "Git", "bin", "bash.exe")] : []),
    ...pathDirectories(env)
      .filter((dir) => !/[\\/](system32|windowsapps)[\\/]?$/i.test(dir))
      .map((dir) => win.join(dir, "bash.exe")),
  ];
  return candidates.find(isFile);
}

const isBusybox = (executable: string) => /^busybox[^\\]*\.exe$/i.test(win.basename(executable));

/** busybox-w32 needs no MSYS, so it runs in every tier. Looked for beside lowbox first. */
function findBusybox(env: NodeJS.ProcessEnv): string | undefined {
  const local = lookupEnv(env, "LOCALAPPDATA");
  const dirs = [...(local ? [win.join(local, "lowbox", "bin")] : []), ...pathDirectories(env)];
  const names = ["busybox.exe", "busybox64u.exe", "busybox64.exe"];
  return dirs.flatMap((dir) => names.map((name) => win.join(dir, name))).find(isFile);
}

/**
 * git runs hooks, aliases and local clones through the `sh` on its PATH, and its
 * own is MSYS. busybox acts as `sh` when that is its name.
 */
function busyboxAsSh(busybox: string): string | undefined {
  const sh = win.join(win.dirname(busybox), "sh", "sh.exe");
  if (isFile(sh)) return sh;
  try {
    mkdirSync(win.dirname(sh), { recursive: true });
    copyFileSync(busybox, sh);
    return sh;
  } catch {
    return undefined; // busybox sits in a folder this user cannot write
  }
}

/** MSYS2 and Cygwin programs load one of these from their own folder, or Git's from `usr\\bin`. */
function usesMsys(executable: string): boolean {
  const dir = win.dirname(executable);
  return [dir, win.join(dir, "..", "usr", "bin")].some((folder) =>
    ["msys-2.0.dll", "cygwin1.dll"].some((dll) => isFile(win.join(folder, dll))),
  );
}

function resolveShell(
  setting: ShellSetting,
  explicit: string,
  host: HostKind,
  tier: Tier,
  env: NodeJS.ProcessEnv,
  presetBash: string | undefined,
): ShellSpec {
  const local = host === "local" || host === "mxc-session";
  const spec = (kind: ShellSpec["kind"], executable: string): ShellSpec =>
    kind === "bash" && isBusybox(executable)
      ? { kind, executable, args: ["sh", ...SHELL_ARGS.bash], busybox: true }
      : { kind, executable, args: SHELL_ARGS[kind] };
  if (explicit) {
    const base = win.basename(explicit).toLowerCase();
    const kind =
      setting !== "auto"
        ? setting
        : /^(powershell|pwsh)/.test(base)
          ? "powershell"
          : base.startsWith("cmd")
            ? "cmd"
            : "bash";
    return spec(kind, explicit);
  }
  const systemRoot = lookupEnv(env, "SystemRoot") || "C:\\Windows";
  if (setting === "powershell") {
    return spec("powershell", win.join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"));
  }
  if (setting === "bash" || setting === "auto") {
    // Git Bash cannot run in an AppContainer; see `usesMsys`.
    const bash = !local ? undefined : tier === "restricted" ? findBash(env, presetBash) : findBusybox(env);
    if (bash) return spec("bash", bash);
    if (setting === "bash") {
      throw new LowboxError(
        !local
          ? "set shellPath to the guest bash.exe"
          : tier === "restricted"
            ? "shell is bash but no bash.exe was found; set shellPath"
            : `Git Bash cannot run in the ${tier} tier. Put busybox64u.exe from https://frippery.org/busybox/ in ` +
              "%LOCALAPPDATA%\\lowbox\\bin as busybox.exe, or use shell auto, cmd or powershell",
      );
    }
  }
  return spec("cmd", win.join(systemRoot, "System32", "cmd.exe"));
}

interface Spec extends Omit<DesignInput, "rationale" | "workspace"> {}

/**
 * The user's PATH would make every command lookup probe (and ask approval for)
 * dozens of directories, so only Windows and the granted tools are on it.
 */
function sandboxPath(env: NodeJS.ProcessEnv, executables: string[]): string {
  const systemRoot = lookupEnv(env, "SystemRoot") || "C:\\Windows";
  const system32 = win.join(systemRoot, "System32");
  const dirs = [
    system32,
    systemRoot,
    win.join(system32, "Wbem"),
    win.join(system32, "WindowsPowerShell", "v1.0"),
    ...executables.map((executable) => win.dirname(executable)),
  ];
  return [...new Set(dirs)].join(";");
}

function build(spec: Required<Pick<Spec, "name">> & Spec, settings: Settings, ctx: BuildContext): BuiltProfile {
  const workspace = ctx.cwd;
  const ownSession = spec.ownSession ?? settings.ownSession;
  let host = spec.host ?? settings.host;
  if (ownSession && host === "local") host = "mxc-session";
  const tools = spec.tools ?? settings.tools;
  const presets = resolveToolPresets(tools, { env: ctx.env, host });
  const tier = spec.tier ?? settings.tier;
  const shell = resolveShell(
    spec.shell ?? settings.shell,
    spec.shellPath ?? settings.shellPath,
    host,
    tier,
    ctx.env,
    presets.shellPath,
  );
  // They need fixed load addresses to fork, and Windows randomizes them in AppContainers.
  if (tier !== "restricted" && usesMsys(shell.executable)) {
    throw new LowboxError(
      `${shell.executable} cannot run in the ${tier} tier: Windows does not let MSYS or Cygwin programs work there. ` +
        "Use busybox, or shell auto, cmd or powershell",
    );
  }
  const read = [...presets.readRoots, ...settings.readRoots, ...(spec.read ?? [])];
  const local = host === "local" || host === "mxc-session";
  if (shell.kind === "bash" && local) {
    const root = shell.busybox ? shell.executable : `${installRoot(shell.executable)}/**`;
    read.push(root.replaceAll("\\", "/"));
  }
  let python = settings.pythonPath || presets.resolved.find((preset) => preset.name === "python")?.executable;
  let unreadablePython: string | undefined;
  if (!python && local) {
    const found = findPythons(ctx.env);
    python = found.find((file) => sandboxCanRead(file, ctx.env));
    if (!python) unreadablePython = found[0];
  }
  if (python) read.push(`${win.dirname(python).replaceAll("\\", "/")}/**`);
  if (settings.pythonPackages) read.push(`${settings.pythonPackages.replaceAll("\\", "/")}/**`);
  const executables = presets.resolved.map((preset) => preset.executable);
  if (python && local) executables.push(python);
  if (local) executables.push(shell.executable);
  const git = presets.resolved.find((preset) => preset.name === "git");
  const gitEnv: Record<string, string> = {};
  if (git && shell.busybox) {
    // git puts its own MSYS programs first on PATH, unless it is started directly
    // and `MSYSTEM` says that this was done already.
    const direct = win.join(git.root, "mingw64", "bin", "git.exe");
    const sh = isFile(direct) ? busyboxAsSh(shell.executable) : undefined;
    if (sh) {
      gitEnv.MSYSTEM = "MINGW64";
      executables.unshift(sh, direct);
      read.push(sh.replaceAll("\\", "/"));
    }
  }
  // `private` is the built-in default, so it must not override a session host's own desktop.
  const desktop = spec.desktop ?? (isOwnSessionHost(host) && settings.desktop === "private" ? undefined : settings.desktop);
  const profile = buildProfile(
    {
      workspace,
      workspaceAccess: spec.workspaceAccess ?? settings.workspaceAccess,
      name: spec.name,
      host,
      isolation: spec.isolation ?? settings.isolation,
      image: (spec.image ?? settings.image) || undefined,
      tier,
      read,
      write: [...presets.writeRoots, ...settings.writeRoots, ...(spec.write ?? [])],
      // Deny rules accumulate: a proposed design can never drop a configured one.
      deny: [PROTECTED_PROJECT_DENY, ...settings.denyRoots, ...(spec.deny ?? [])],
      // Ordinary programs touch hundreds of registry keys; prompting for each is unusable.
      registry: { read: spec.registryRead, write: spec.registryWrite, deny: spec.registryDeny, onDenied: "deny" },
      env: local
        ? {
            // Program Files: tools such as Playwright locate installed browsers through them.
            inherit: ["SystemRoot", "PATHEXT", "ComSpec", "ProgramFiles", "ProgramFiles(x86)"],
            set: {
              PATH: sandboxPath(ctx.env, executables),
              // The user's own home is closed, so programs keep their settings here.
              HOME: "${SANDBOX_HOME}",
              USERPROFILE: "${SANDBOX_HOME}",
              // Each sandbox is a first run; skip the welcome text and the HTTPS certificate.
              // Telemetry reads a closed registry key, and `dotnet` crashes when that fails.
              DOTNET_NOLOGO: "1",
              DOTNET_CLI_TELEMETRY_OPTOUT: "1",
              DOTNET_GENERATE_ASPNET_CERTIFICATE: "false",
              // Builds cannot reach a shared MSBuild server and wait for it, and idle
              // build processes keep folders of the project in use.
              DOTNET_CLI_USE_MSBUILD_SERVER: "false",
              MSBUILDDISABLENODEREUSE: "1",
              ...presets.env,
              ...gitEnv,
              ...(settings.pythonPackages ? { PYTHONPATH: settings.pythonPackages } : {}),
            },
          }
        : undefined,
      network: {
        mode: spec.networkMode ?? settings.networkMode,
        allow: spec.networkAllow ?? settings.networkAllow,
      },
      desktop,
      ownSession,
      process: spec.timeoutMs !== undefined ? { default_timeout_ms: spec.timeoutMs } : undefined,
      approvalTimeoutMs: spec.approvalTimeoutMs ?? settings.approvalTimeoutMs,
      maxTreeEntries: settings.maxTreeEntries,
    },
    ctx.env,
  );
  const errors = validateProfile(profile, { workspace, env: ctx.env });
  if (errors.length) throw new LowboxError(errors.join("\n"));
  const lines = renderProfileSummary(profile, {
    workspace,
    env: ctx.env,
    tools,
    shell: `${shell.kind} (${shell.executable})`,
  });
  if (settings.allowHostTools.length) {
    lines.push(`Host tools allowed OUTSIDE the sandbox: ${settings.allowHostTools.join(", ")}`);
  }
  if (unreadablePython) {
    lines.push(
      `sandbox_eval is off: sandboxes cannot read ${unreadablePython}. To allow it, run as administrator: ` +
        `icacls "${win.dirname(unreadablePython)}" /grant "*S-1-15-2-1:(OI)(CI)RX"`,
    );
  }
  return { profile, shell, summary: lines.join("\n"), ...(python ? { python } : {}) };
}

export function sandboxName(value: string | undefined): string {
  const cleaned = (value ?? "").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "");
  return cleaned.slice(0, 48) || "lowbox";
}

export function buildProfileFromSettings(settings: Settings, ctx: BuildContext, name?: string): BuiltProfile {
  return build({ name: sandboxName(name) }, settings, ctx);
}

export function buildProfileFromDesignInput(
  input: DesignInput,
  settings: Settings,
  ctx: BuildContext,
  defaultName?: string,
): BuiltProfile {
  const { rationale, workspace, name, ...spec } = input;
  if (
    workspace !== undefined &&
    normalizeDosPath(workspace, ctx.cwd).toLowerCase() !== normalizeDosPath(ctx.cwd, ctx.cwd).toLowerCase()
  ) {
    throw new LowboxError("lowbox workspace must be the OMP session cwd");
  }
  const built = build({ ...spec, name: sandboxName(name ?? defaultName) }, settings, ctx);
  return { ...built, summary: `Agent rationale: ${rationale}\n${built.summary}` };
}
