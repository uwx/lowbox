import { statSync } from "node:fs";
import path from "node:path";
import { LowboxError } from "./errors.ts";
import { lookupEnv } from "./policy.ts";
import { type HostKind, protectedRootName } from "./profile.ts";
import { findPythons, sandboxCanRead } from "./python.ts";

const win = path.win32;

export interface PresetResolution {
  readRoots: string[];
  /** Settings that point the tools at their files in the user's own home. */
  env: Record<string, string>;
  writeRoots: string[];
  /** A bash executable shipped with a resolved preset. */
  shellPath?: string;
  resolved: Array<{ name: string; executable: string; root: string }>;
}

export interface PresetOptions {
  env: NodeJS.ProcessEnv;
  host: HostKind;
  /** Explicit executable per preset; searched first. */
  toolPaths?: Record<string, string>;
}

interface Preset {
  executables: string[];
  /** Extra directories searched after PATH; unset variables are skipped. */
  common: (env: NodeJS.ProcessEnv) => Array<string | undefined>;
}

const join = (base: string | undefined, ...parts: string[]) => (base ? win.join(base, ...parts) : undefined);

const PRESETS: Record<string, Preset> = {
  git: {
    executables: ["git.exe"],
    common: (env) => [
      join(lookupEnv(env, "ProgramFiles"), "Git", "cmd"),
      join(lookupEnv(env, "ProgramFiles(x86)"), "Git", "cmd"),
      join(lookupEnv(env, "LOCALAPPDATA"), "Programs", "Git", "cmd"),
    ],
  },
  es: { executables: ["es.exe"], common: (env) => [join(lookupEnv(env, "ProgramFiles"), "Everything")] },
  godot: {
    executables: ["godot.exe", "godot4.exe", "Godot.exe"],
    common: (env) => [
      lookupEnv(env, "ProgramFiles"),
      join(lookupEnv(env, "ProgramFiles"), "Godot"),
      join(lookupEnv(env, "LOCALAPPDATA"), "Programs"),
      join(lookupEnv(env, "LOCALAPPDATA"), "Programs", "Godot"),
    ],
  },
  node: { executables: ["node.exe"], common: () => [] },
  python: { executables: ["python.exe"], common: () => [] },
  cargo: { executables: ["cargo.exe"], common: () => [] },
};

export function isFile(file: string): boolean {
  try {
    return statSync(file).isFile();
  } catch {
    return false;
  }
}

export function pathDirectories(env: NodeJS.ProcessEnv): string[] {
  return (lookupEnv(env, "PATH") ?? "")
    .split(";")
    .map((dir) => dir.trim().replace(/^"|"$/g, ""))
    .filter(Boolean);
}

/** `<root>\cmd\git.exe`, `<root>\bin\bash.exe`, `<root>\usr\bin\bash.exe` → `<root>`. */
export function installRoot(executable: string): string {
  let dir = win.dirname(executable);
  if (/^(cmd|bin)$/i.test(win.basename(dir))) dir = win.dirname(dir);
  if (/^(usr|mingw64|mingw32)$/i.test(win.basename(dir))) dir = win.dirname(dir);
  return dir;
}

const rule = (dir: string) => `${dir.replaceAll("\\", "/").replace(/\/+$/, "")}/**`;

export function resolveToolPresets(names: string[], opts: PresetOptions): PresetResolution {
  const result: PresetResolution = { readRoots: [], env: {}, writeRoots: [], resolved: [] };
  // Guests only see the mapped workspace; host paths mean nothing there.
  if (opts.host === "windows-sandbox" || opts.host === "windows-container") return result;
  const { env } = opts;
  for (const name of names.map((n) => n.trim().toLowerCase()).filter(Boolean)) {
    if (name === "custom") continue;
    const preset = PRESETS[name];
    if (!preset) throw new LowboxError(`unknown tool preset "${name}" (${Object.keys(PRESETS).join(", ")}, custom)`);
    const dirs = [...pathDirectories(env), ...preset.common(env).filter((dir): dir is string => !!dir)];
    const pythons = name === "python" ? findPythons(env) : [];
    const python = pythons.find((file) => sandboxCanRead(file, env)) ?? pythons[0];
    const candidates = [
      ...(opts.toolPaths?.[name] ? [opts.toolPaths[name]] : []),
      ...(python ? [python] : []),
      ...dirs.flatMap((dir) => preset.executables.map((exe) => win.join(dir, exe))),
    ];
    const executable = candidates.find(isFile);
    if (!executable) {
      throw new LowboxError(
        `tool preset "${name}": ${preset.executables.join("/")} not found (searched ${[...new Set(dirs)].join("; ")})`,
      );
    }
    let root = win.dirname(executable);
    if (name === "git") {
      const top = installRoot(executable);
      if (!protectedRootName(top, env)) root = top;
      const home = lookupEnv(env, "USERPROFILE");
      const [config, attributes] = [join(home, ".gitconfig"), join(home, ".gitattributes")];
      for (const file of [config, attributes]) if (file && isFile(file)) result.readRoots.push(file.replaceAll("\\", "/"));
      if (config && isFile(config)) result.env.GIT_CONFIG_GLOBAL = config;
      result.shellPath = [win.join(root, "bin", "bash.exe"), win.join(root, "usr", "bin", "bash.exe")].find(isFile);
    }
    result.readRoots.push(rule(root));
    if (name === "cargo") {
      const rustup = join(lookupEnv(env, "USERPROFILE"), ".rustup");
      try {
        if (rustup && statSync(rustup).isDirectory()) {
          result.readRoots.push(rule(rustup));
          result.env.RUSTUP_HOME = rustup;
        }
      } catch {
        // no rustup installation
      }
    }
    result.resolved.push({ name, executable, root });
  }
  return result;
}
