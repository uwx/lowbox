/**
 * Plugin settings declared in `package.json#omp.settings`. omp persists them in
 * its plugin lockfile and `.omp/plugin-overrides.json`; this reads both the way
 * omp's `PluginManager.getPluginSettings` does (not part of the extension API).
 */
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import {
  type DesktopMode,
  HOST_KINDS,
  type HostKind,
  ISOLATIONS,
  type Isolation,
  type NetworkMode,
  TIERS,
  type Tier,
  type WorkspaceAccess,
} from "@lowbox/client";

export const PLUGIN_NAME = "omp-lowbox";

export type ShellSetting = "auto" | "cmd" | "powershell" | "bash";
export type ApprovalMode = "prompt" | "deny" | "external";

export interface Settings {
  autoStart: boolean;
  host: HostKind;
  isolation: Isolation;
  image: string;
  tier: Tier;
  workspaceAccess: WorkspaceAccess;
  tools: string[];
  readRoots: string[];
  writeRoots: string[];
  denyRoots: string[];
  networkMode: NetworkMode;
  networkAllow: string[];
  desktop: DesktopMode;
  ownSession: boolean;
  shell: ShellSetting;
  shellPath: string;
  approvalMode: ApprovalMode;
  approvalTimeoutMs: number;
  maxTreeEntries: number;
  keepHome: boolean;
  lowboxPipe: string;
  autoSpawn: boolean;
  lowboxdPath: string;
  pythonPath: string;
  pythonPackages: string;
  allowHostTools: string[];
}

export const DEFAULT_SETTINGS: Readonly<Settings> = {
  autoStart: false,
  host: "local",
  isolation: "default",
  image: "",
  tier: "appcontainer",
  workspaceAccess: "read-write",
  tools: ["git"],
  readRoots: [],
  writeRoots: [],
  denyRoots: [],
  networkMode: "none",
  networkAllow: [],
  desktop: "private",
  ownSession: false,
  shell: "auto",
  shellPath: "",
  approvalMode: "prompt",
  approvalTimeoutMs: 120_000,
  maxTreeEntries: 200_000,
  keepHome: false,
  lowboxPipe: "",
  autoSpawn: true,
  lowboxdPath: "",
  pythonPath: "",
  pythonPackages: "",
  allowHostTools: [],
};

export function splitList(value: string, separators: RegExp): string[] {
  return value
    .split(separators)
    .map((item) => item.trim())
    .filter(Boolean);
}

/** Coerce raw, possibly hand-edited values, keeping defaults for anything invalid. */
export function parseSettings(raw: Record<string, unknown>): Settings {
  const d = DEFAULT_SETTINGS;
  const bool = (key: "autoStart" | "ownSession" | "keepHome" | "autoSpawn") => {
    const value = raw[key];
    if (typeof value === "boolean") return value;
    return value === "true" ? true : value === "false" ? false : d[key];
  };
  const pick = <T extends string>(key: keyof Settings, values: readonly T[]): T =>
    values.includes(raw[key] as T) ? (raw[key] as T) : (d[key] as T);
  const text = (key: "image" | "shellPath" | "lowboxPipe" | "lowboxdPath" | "pythonPath" | "pythonPackages") => {
    const value = raw[key];
    return typeof value === "string" ? value.trim() : d[key];
  };
  const list = (key: keyof Settings, separators: RegExp) => {
    const value = raw[key];
    return typeof value === "string" ? splitList(value, separators) : [...(d[key] as string[])];
  };
  const names = /[,;\r\n]+/;
  const roots = /[;\r\n]+/;
  const timeout = Number(raw.approvalTimeoutMs ?? Number.NaN);
  const maxEntries = Number(raw.maxTreeEntries ?? Number.NaN);
  return {
    autoStart: bool("autoStart"),
    host: pick("host", HOST_KINDS),
    isolation: pick("isolation", ISOLATIONS),
    image: text("image"),
    tier: pick("tier", TIERS),
    workspaceAccess: pick("workspaceAccess", ["read-only", "read-write"] as const),
    tools: list("tools", names),
    readRoots: list("readRoots", roots),
    writeRoots: list("writeRoots", roots),
    denyRoots: list("denyRoots", roots),
    networkMode: pick("networkMode", ["none", "filtered", "full"] as const),
    networkAllow: list("networkAllow", /[,;\s]+/),
    desktop: pick("desktop", ["inherit", "private", "none"] as const),
    ownSession: bool("ownSession"),
    shell: pick("shell", ["auto", "cmd", "powershell", "bash"] as const),
    shellPath: text("shellPath"),
    approvalMode: pick("approvalMode", ["prompt", "deny", "external"] as const),
    approvalTimeoutMs:
      Number.isFinite(timeout) && timeout > 0
        ? Math.min(3_600_000, Math.max(1000, Math.round(timeout)))
        : d.approvalTimeoutMs,
    maxTreeEntries: Number.isSafeInteger(maxEntries) && maxEntries >= 0 ? maxEntries : d.maxTreeEntries,
    keepHome: bool("keepHome"),
    lowboxPipe: text("lowboxPipe"),
    autoSpawn: bool("autoSpawn"),
    lowboxdPath: text("lowboxdPath"),
    pythonPath: text("pythonPath"),
    pythonPackages: text("pythonPackages"),
    allowHostTools: list("allowHostTools", names),
  };
}

function readJson(path: string): Record<string, unknown> | undefined {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function pluginEntry(file: Record<string, unknown> | undefined): Record<string, unknown> {
  const settings = file?.settings as Record<string, unknown> | undefined;
  const entry = settings?.[PLUGIN_NAME];
  return entry && typeof entry === "object" ? (entry as Record<string, unknown>) : {};
}

export interface HostPaths {
  /** omp's agent directory (`pi.pi.getAgentDir()`). */
  agentDir?: string;
  env?: Record<string, string | undefined>;
  platform?: string;
  home?: string;
}

/** Where omp keeps `omp-plugins.lock.json` (pi-utils `dirs.ts`: profiles, XDG, custom agent dir). */
export function lockfilePath(paths: HostPaths = {}): string {
  const env = paths.env ?? process.env;
  const platform = paths.platform ?? process.platform;
  const home = paths.home ?? (env.HOME || homedir());
  const base = join(home, env.PI_CONFIG_DIR || ".omp");

  let configRoot = base;
  let xdgSubdir: string[] | undefined = [];
  if (paths.agentDir !== undefined) {
    const root = dirname(paths.agentDir);
    if (basename(paths.agentDir) === "agent" && dirname(root) === join(base, "profiles")) {
      configRoot = root;
      xdgSubdir = ["profiles", basename(root)];
    } else if (paths.agentDir !== join(base, "agent")) {
      xdgSubdir = undefined;
    }
  }
  if (xdgSubdir && env.XDG_DATA_HOME && (platform === "linux" || platform === "darwin")) {
    const xdgRoot = join(env.XDG_DATA_HOME, "omp", ...xdgSubdir);
    if (existsSync(xdgRoot)) return join(xdgRoot, "plugins", "omp-plugins.lock.json");
  }
  return join(configRoot, "plugins", "omp-plugins.lock.json");
}

export function loadSettings(options: { cwd: string } & HostPaths): Settings {
  const global = pluginEntry(readJson(lockfilePath(options)));
  const project = pluginEntry(readJson(join(options.cwd, ".omp", "plugin-overrides.json")));
  return parseSettings({ ...global, ...project });
}
