/** Profile JSON matching `crates/lowboxd/src/profile.rs`. */
import { LowboxError } from "./errors.ts";
import { expandPattern, hasWildcard, lookupEnv, normalizeDosPath, pathInside } from "./policy.ts";

export type HostKind = "local" | "mxc-session" | "windows-sandbox" | "windows-container";
export type Isolation = "default" | "process" | "hyperv";
export type Tier = "appcontainer" | "lpac" | "restricted";
export type WorkspaceAccess = "read-only" | "read-write";
export type NetworkMode = "none" | "filtered" | "full";
export type DesktopMode = "inherit" | "private" | "none";

export const HOST_KINDS: readonly HostKind[] = ["local", "mxc-session", "windows-sandbox", "windows-container"];
/** Hosts whose desktop the user is not looking at. */
export function isOwnSessionHost(host: HostKind): boolean {
  return host === "mxc-session" || host === "windows-sandbox";
}

export const ISOLATIONS: readonly Isolation[] = ["default", "process", "hyperv"];
export const TIERS: readonly Tier[] = ["appcontainer", "lpac", "restricted"];

export interface SandboxSection {
  name: string;
  tier: Tier;
  capabilities: string[];
}

export interface HostSection {
  kind?: HostKind;
  image?: string;
  isolation?: Isolation;
}

export interface FilesystemSection {
  read: string[];
  write: string[];
  deny: string[];
  on_denied: "prompt" | "deny";
  probe: "deny_quietly" | "prompt";
  unc: "deny" | "prompt";
  /** Refuse larger trees; 0 is unlimited, and unset is the broker's default. */
  max_tree_entries?: number;
}

export interface RegistrySection {
  read: string[];
  write: string[];
  deny: string[];
  on_denied: "prompt" | "deny";
}

export interface NetworkSection {
  mode: NetworkMode;
  allow: string[];
  on_unknown: "prompt" | "deny";
  loopback_ports: number[];
}

export interface ProcessSection {
  max_processes: number;
  memory_limit_mb: number;
  cpu_rate_percent: number;
  default_timeout_ms: number;
  inject_children: boolean;
  /** Blocks programs that load user32 (git, shells, GUI tools); off by default. */
  disable_win32k: boolean;
}

export interface UiSection {
  desktop: DesktopMode;
  clipboard: "none" | "read" | "write" | "both";
}

export interface EnvSection {
  inherit: string[];
  set: Record<string, string>;
}

export interface InjectRule {
  image: string[];
  args_exclude?: string[];
  mode?: "hook" | "skip";
}

export interface LowboxProfile {
  schema: 1;
  sandbox: SandboxSection;
  host: HostSection;
  filesystem: FilesystemSection;
  registry: RegistrySection;
  network: NetworkSection;
  process: ProcessSection;
  ui: UiSection;
  env: EnvSection;
  inject: InjectRule[];
  approval_timeout_ms?: number;
  approvals: { timeout_ms?: number };
}

export interface ProfileInput {
  workspace: string;
  workspaceAccess: WorkspaceAccess;
  name?: string;
  host?: HostKind;
  isolation?: Isolation;
  image?: string;
  tier?: Tier;
  /** Preset names, for display only; their roots arrive through `read`/`write`. */
  tools?: string[];
  read?: string[];
  write?: string[];
  deny?: string[];
  registry?: { read?: string[]; write?: string[]; deny?: string[]; onDenied?: "prompt" | "deny" };
  network?: { mode?: NetworkMode; allow?: string[] };
  desktop?: DesktopMode;
  ownSession?: boolean;
  clipboard?: UiSection["clipboard"];
  process?: Partial<ProcessSection>;
  approvalTimeoutMs?: number;
  maxTreeEntries?: number;
  env?: Partial<EnvSection>;
}

export const DEFAULT_PROFILE_ENV: EnvSection = {
  inherit: ["PATH", "SystemRoot", "PATHEXT", "ComSpec"],
  set: {
    TEMP: "${SANDBOX_HOME}/tmp",
    TMP: "${SANDBOX_HOME}/tmp",
    APPDATA: "${SANDBOX_HOME}/appdata",
    LOCALAPPDATA: "${SANDBOX_HOME}/localappdata",
    CARGO_HOME: "${SANDBOX_HOME}/cargo",
    npm_config_cache: "${SANDBOX_HOME}/npm",
  },
};

export const SANDBOX_HOME_PLACEHOLDER = "<sandbox home>";

/** Case-insensitive de-duplication that keeps the first spelling. */
function unique(...lists: Array<string[] | undefined>): string[] {
  const seen = new Map<string, string>();
  for (const value of lists.flatMap((list) => list ?? [])) {
    const trimmed = value.trim();
    const key = trimmed.replaceAll("\\", "/").toLowerCase();
    if (trimmed && !seen.has(key)) seen.set(key, trimmed);
  }
  return [...seen.values()];
}

/** The literal directory prefix of a pattern, up to the first wildcard segment. */
export function staticRoot(pattern: string): string | undefined {
  const segments = pattern.replaceAll("\\", "/").split("/");
  const wildcard = segments.findIndex(hasWildcard);
  const root = (wildcard === -1 ? segments : segments.slice(0, wildcard)).join("/");
  return root || undefined;
}

export function protectedRootName(path: string, env: NodeJS.ProcessEnv = process.env): string | undefined {
  const key = (value: string) => value.replaceAll("\\", "/").replace(/\/+$/, "").toLowerCase();
  const target = key(path);
  if (/^[a-z]:$/.test(target)) return `drive root ${path}`;
  for (const [name, label] of [
    ["SystemRoot", "%SystemRoot%"],
    ["ProgramFiles", "%ProgramFiles%"],
    ["ProgramFiles(x86)", "%ProgramFiles%"],
    ["ProgramW6432", "%ProgramFiles%"],
    ["USERPROFILE", "%USERPROFILE%"],
  ] as const) {
    const value = lookupEnv(env, name);
    if (value && key(value) === target) return label;
  }
  return undefined;
}

function rootInside(workspace: string, pattern: string, env: NodeJS.ProcessEnv): boolean {
  const expanded = expandPattern(pattern, workspace, env);
  const root = staticRoot(expanded);
  if (!root || expanded.startsWith("**") || expanded.startsWith(SANDBOX_HOME_PLACEHOLDER)) return false;
  return pathInside(workspace, normalizeDosPath(root, workspace));
}

export function buildProfile(input: ProfileInput, env: NodeJS.ProcessEnv = process.env): LowboxProfile {
  if (input.workspaceAccess === "read-only") {
    const inside = (input.write ?? []).find((root) => rootInside(input.workspace, root, env));
    if (inside) throw new LowboxError(`write root ${inside} is inside the read-only workspace`);
  }
  const hostKind: HostKind =
    input.ownSession && (input.host ?? "local") === "local" ? "mxc-session" : (input.host ?? "local");
  // A separate window station has no display; inside another session the session's own desktop is already private.
  const desktop = input.desktop ?? (isOwnSessionHost(hostKind) ? "inherit" : "private");
  const workspaceRule = "${WORKSPACE}/**";
  const profile: LowboxProfile = {
    schema: 1,
    sandbox: { name: input.name ?? "lowbox", tier: input.tier ?? "appcontainer", capabilities: [] },
    host: {
      kind: hostKind,
      ...(input.image ? { image: input.image } : {}),
      ...(input.isolation && input.isolation !== "default" ? { isolation: input.isolation } : {}),
    },
    filesystem: {
      read: unique([workspaceRule], input.read),
      write: unique(
        ["${SANDBOX_HOME}/**"],
        input.workspaceAccess === "read-write" ? [workspaceRule] : [],
        input.write,
      ),
      deny: unique(input.deny),
      on_denied: "prompt",
      probe: "deny_quietly",
      unc: "deny",
      ...(input.maxTreeEntries !== undefined ? { max_tree_entries: input.maxTreeEntries } : {}),
    },
    registry: {
      read: unique(input.registry?.read),
      write: unique(input.registry?.write),
      deny: unique(input.registry?.deny),
      on_denied: input.registry?.onDenied ?? "prompt",
    },
    network: {
      mode: input.network?.mode ?? "none",
      allow: unique(input.network?.allow),
      on_unknown: "prompt",
      loopback_ports: [],
    },
    process: {
      max_processes: 64,
      memory_limit_mb: 8192,
      cpu_rate_percent: 80,
      default_timeout_ms: 600_000,
      inject_children: true,
      disable_win32k: false,
      ...input.process,
    },
    ui: { desktop, clipboard: input.clipboard ?? "none" },
    env: {
      inherit: unique(input.env?.inherit ?? DEFAULT_PROFILE_ENV.inherit),
      set: { ...DEFAULT_PROFILE_ENV.set, ...input.env?.set },
    },
    inject: [],
    approvals: {},
  };
  if (input.approvalTimeoutMs !== undefined) {
    profile.approval_timeout_ms = input.approvalTimeoutMs;
    profile.approvals.timeout_ms = input.approvalTimeoutMs;
  }
  return profile;
}

export interface ProfileContext {
  workspace: string;
  env?: NodeJS.ProcessEnv;
}

/** Client-side pre-checks for clearer errors; `sandbox.create` remains authoritative. */
export function validateProfile(profile: LowboxProfile, opts: ProfileContext): string[] {
  const env = opts.env ?? process.env;
  const errors: string[] = [];
  if (profile.schema !== 1) errors.push(`unsupported profile schema ${profile.schema}`);
  if (!profile.sandbox.name.trim()) errors.push("sandbox.name must not be empty");
  if (profile.host.kind && !HOST_KINDS.includes(profile.host.kind)) errors.push(`invalid host.kind ${profile.host.kind}`);
  if (profile.host.isolation && !ISOLATIONS.includes(profile.host.isolation)) {
    errors.push(`invalid host.isolation ${profile.host.isolation}`);
  }
  if (profile.host.image !== undefined && !profile.host.image.trim()) errors.push("host.image must not be empty");
  const limits = profile.process;
  for (const key of ["max_processes", "memory_limit_mb", "default_timeout_ms"] as const) {
    if (!(limits[key] > 0)) errors.push(`process.${key} must be > 0`);
  }
  if (!(limits.cpu_rate_percent >= 1 && limits.cpu_rate_percent <= 100)) {
    errors.push("process.cpu_rate_percent must be in 1..=100");
  }
  for (const entry of profile.network.allow) {
    const match = /^(.+):(\d+)$/.exec(entry);
    if (!match || Number(match[2]) > 65535) errors.push(`network allow entry "${entry}" must be host:port`);
  }
  for (const [list, standing] of [
    [profile.registry.read, true],
    [profile.registry.write, true],
    [profile.registry.deny, false],
  ] as const) {
    for (const entry of list) {
      const norm = entry.trim().replaceAll("\\", "/");
      const upper = norm.toUpperCase();
      if (!/^(HKLM|HKCU|HKU)(\/|$)/.test(upper)) {
        errors.push(`registry pattern "${entry}" must start with HKLM\\, HKCU\\ or HKU\\`);
      } else if (norm.includes("//") || norm.endsWith("/")) {
        errors.push(`registry pattern "${entry}" has an empty segment`);
      } else if (standing) {
        const root = staticRoot(upper) ?? "";
        if (root === "HKLM" || root === "HKCU" || root === "HKU" || /^HKU\/[^/]+$/.test(root)) {
          errors.push(`standing registry rule "${entry}" targets a protected hive root`);
        }
      }
    }
  }
  for (const pattern of [...profile.filesystem.read, ...profile.filesystem.write]) {
    const root = staticRoot(expandPattern(pattern, opts.workspace, env));
    const name = root ? protectedRootName(root, env) : undefined;
    if (name) errors.push(`refusing standing grant on ${name} (${pattern})`);
  }
  // A read-only workspace is exactly one without the workspace write rule.
  if (!profile.filesystem.write.includes("${WORKSPACE}/**")) {
    for (const pattern of profile.filesystem.write) {
      if (rootInside(opts.workspace, pattern, env)) errors.push(`write root ${pattern} is inside the read-only workspace`);
    }
  }
  return errors;
}

export interface ResolvedProfilePaths {
  read: string[];
  write: string[];
  deny: string[];
  registry: { read: string[]; write: string[]; deny: string[] };
}

export function resolveProfilePaths(profile: LowboxProfile, opts: ProfileContext): ResolvedProfilePaths {
  const env = opts.env ?? process.env;
  const expand = (list: string[]) => list.map((pattern) => expandPattern(pattern, opts.workspace, env));
  return {
    read: expand(profile.filesystem.read),
    write: expand(profile.filesystem.write),
    deny: expand(profile.filesystem.deny),
    registry: {
      read: [...profile.registry.read],
      write: [...profile.registry.write],
      deny: [...profile.registry.deny],
    },
  };
}

export interface SummaryOptions extends ProfileContext {
  tools?: string[];
  shell?: string;
}

/** Everything a user must see before approving `sandbox.create`. */
export function renderProfileSummary(profile: LowboxProfile, opts: SummaryOptions): string[] {
  const paths = resolveProfilePaths(profile, opts);
  const list = (values: string[]) => (values.length ? values.join(", ") : "(none)");
  const { host, network, ui, process: limits } = profile;
  const writable = profile.filesystem.write.includes("${WORKSPACE}/**");
  return [
    `Sandbox: ${profile.sandbox.name} (tier ${profile.sandbox.tier})`,
    `Host: ${host.kind ?? "local"}, isolation ${host.isolation ?? "default"}${host.image ? `, image ${host.image}` : ""}`,
    `Workspace: ${opts.workspace} (${writable ? "read-write" : "read-only"})`,
    `Read roots: ${list(paths.read)}`,
    `Write roots: ${list(paths.write)}`,
    `Deny: ${list(paths.deny)}`,
    `Tool presets: ${list(opts.tools ?? [])}`,
    `Network: ${network.mode}${network.allow.length ? ` (allow ${network.allow.join(", ")})` : ""}`,
    `Desktop: ${ui.desktop}${isOwnSessionHost(host.kind ?? "local") ? " (inside the session host)" : ""}, clipboard ${ui.clipboard}`,
    `Registry read: ${list(paths.registry.read)}`,
    `Registry write: ${list(paths.registry.write)}`,
    `Registry deny: ${list(paths.registry.deny)}`,
    `Unlisted registry keys: ${profile.registry.on_denied === "deny" ? "denied without asking" : "ask"}`,
    ...(profile.env.set.PATH ? [`PATH: ${profile.env.set.PATH}`] : []),
    `Limits: ${limits.max_processes} processes, ${limits.memory_limit_mb} MB, ${limits.cpu_rate_percent}% CPU, ${limits.default_timeout_ms} ms timeout`,
    `Win32k system calls: ${limits.disable_win32k ? "blocked" : "allowed"}`,
    `Approval timeout: ${profile.approval_timeout_ms ?? "broker default"}${profile.approval_timeout_ms ? " ms" : ""}`,
    ...(opts.shell ? [`Shell: ${opts.shell}`] : []),
  ];
}
