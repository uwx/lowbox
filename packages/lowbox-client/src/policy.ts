/**
 * Lexical + on-disk path guards mirroring lowbox rule evaluation, for tools that
 * run host-side and therefore never pass through the sandbox hook.
 */
import { existsSync, lstatSync, realpathSync } from "node:fs";
import path from "node:path";
import { LowboxError } from "./errors.ts";
import { type LowboxProfile, SANDBOX_HOME_PLACEHOLDER } from "./profile.ts";

const win = path.win32;

export function lookupEnv(env: NodeJS.ProcessEnv, name: string): string | undefined {
  if (env[name] !== undefined) return env[name];
  const upper = name.toUpperCase();
  const key = Object.keys(env).find((k) => k.toUpperCase() === upper);
  return key === undefined ? undefined : env[key];
}

export function hasWildcard(segment: string): boolean {
  return /[*?[{]/.test(segment);
}

/** Resolve `.`/`..`, use backslashes and an uppercase drive letter. */
export function normalizeDosPath(value: string, cwd: string): string {
  const resolved = win.resolve(cwd, value.replaceAll("/", "\\"));
  return resolved.replace(/^[a-z]:/, (drive) => drive.toUpperCase());
}

export function pathInside(root: string, target: string): boolean {
  const relative = win.relative(normalizeDosPath(root, root), normalizeDosPath(target, root));
  return relative === "" || (!win.isAbsolute(relative) && relative !== ".." && !relative.startsWith("..\\"));
}

/** Expand `${VAR}`/`%VAR%` and make relative patterns workspace-relative, forward slashes. */
export function expandPattern(pattern: string, workspace: string, env: NodeJS.ProcessEnv = process.env): string {
  let out = pattern.replace(/\$\{([^}]+)\}|%([^%]+)%/g, (whole, braced: string, percent: string) => {
    const name = braced ?? percent;
    if (name === "WORKSPACE") return workspace;
    if (name === "SANDBOX_HOME") return SANDBOX_HOME_PLACEHOLDER;
    const value = lookupEnv(env, name);
    if (value !== undefined) return value;
    if (braced === undefined) return whole;
    throw new LowboxError(`unknown variable \${${name}} in profile`);
  });
  out = out.replaceAll("\\", "/");
  if (!out.startsWith("//")) out = out.replace(/\/{2,}/g, "/");
  out = out.replace(/^[a-z]:/, (drive) => drive.toUpperCase());
  const absolute = /^[A-Za-z]:\//.test(out) || out.startsWith("//") || out.startsWith(SANDBOX_HOME_PLACEHOLDER);
  if (absolute || out.startsWith("**")) return out;
  return `${workspace.replaceAll("\\", "/").replace(/\/+$/, "")}/${out.replace(/^\/+/, "")}`;
}

function globRegex(pattern: string): RegExp {
  let re = "";
  let braces = 0;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === "*") {
      if (pattern[i + 1] !== "*") {
        re += "[^/]*";
        continue;
      }
      i++;
      const segmentStart = i === 1 || pattern[i - 2] === "/";
      if (segmentStart && pattern[i + 1] === "/") {
        re += "(?:.*/)?";
        i++;
      } else re += ".*";
    } else if (ch === "?") re += "[^/]";
    else if (ch === "[" && pattern.indexOf("]", i + 2) !== -1) {
      const end = pattern.indexOf("]", i + 2);
      const body = pattern.slice(i + 1, end).replaceAll("\\", "\\\\").replace(/^!/, "^");
      re += `[${body}]`;
      i = end;
    } else if (ch === "{") {
      braces++;
      re += "(?:";
    } else if (ch === "}" && braces) {
      braces--;
      re += ")";
    } else if (ch === "," && braces) re += "|";
    else re += ch.replace(/[.+^${}()|[\]\\]/, "\\$&");
  }
  return new RegExp(`^${re}$`, "i");
}

/** Case-insensitive glob; matches `path` or `path/` like lowbox's compiled rules. */
export function globMatch(pattern: string, target: string): boolean {
  const regex = globRegex(pattern.replaceAll("\\", "/"));
  const normalized = target.replaceAll("\\", "/");
  return regex.test(normalized) || regex.test(`${normalized}/`);
}

export interface PolicyVerdict {
  allowed: boolean;
  reason?: string;
}

/** Deny rules first; reads accept read or write rules, writes need a write rule. */
export function evaluateFilePolicy(
  profile: LowboxProfile,
  workspace: string,
  target: string,
  access: "read" | "write",
  env: NodeJS.ProcessEnv = process.env,
): PolicyVerdict {
  const absolute = normalizeDosPath(target, workspace);
  const matching = (rules: string[]) => rules.find((rule) => globMatch(expandPattern(rule, workspace, env), absolute));
  const denied = matching(profile.filesystem.deny);
  if (denied) return { allowed: false, reason: `${absolute} matches deny rule ${denied}` };
  const rules =
    access === "write" ? profile.filesystem.write : [...profile.filesystem.write, ...profile.filesystem.read];
  if (matching(rules)) return { allowed: true };
  return { allowed: false, reason: `no ${access} rule covers ${absolute}` };
}

/** Real path of the deepest existing ancestor plus the missing tail; undefined for dangling links. */
function realTarget(absolute: string): string | undefined {
  const tail: string[] = [];
  for (let current = absolute; ; ) {
    try {
      return win.join(realpathSync.native(current), ...tail);
    } catch {
      try {
        lstatSync(current);
        return undefined;
      } catch {
        const parent = win.dirname(current);
        if (parent === current) return absolute;
        tail.unshift(win.basename(current));
        current = parent;
      }
    }
  }
}

/**
 * Spellings the host tools rewrite before resolving (`~`, `@`, `:` prefixes,
 * URLs, UNC, POSIX drive aliases, unicode spaces, quotes) are refused.
 */
function rewritable(value: string): boolean {
  return (
    value !== value.trim() ||
    /^[~@:"'/\\]/.test(value) ||
    /["']$/.test(value) ||
    /[\0\u00a0\u2000-\u200b\u202f\u205f\u3000]/.test(value) ||
    value.includes("://") ||
    /^[A-Za-z]:(?![\\/])/.test(value)
  );
}

/** Every alternative a brace glob can produce; undefined when there are too many to check. */
function expandBraces(value: string): string[] | undefined {
  let results = [value];
  for (;;) {
    let changed = false;
    results = results.flatMap((item) => {
      const match = /\{([^{}]*)\}/.exec(item);
      if (!match) return [item];
      changed = true;
      return match[1]!.split(",").map((alt) => item.slice(0, match.index) + alt + item.slice(match.index + match[0].length));
    });
    if (results.length > 64) return undefined;
    if (!changed) return results;
  }
}

/**
 * Guard a path (or glob) used by a host-side tool: it must stay inside the
 * workspace, lexically and after following links, and satisfy the profile.
 */
export function guardNativePath(
  profile: LowboxProfile,
  workspace: string,
  value: string,
  access: "read" | "write",
  env: NodeJS.ProcessEnv = process.env,
): PolicyVerdict {
  if (access === "write" && !profile.filesystem.write.includes("${WORKSPACE}/**")) {
    return { allowed: false, reason: "the sandbox workspace is read-only" };
  }
  if (!value || rewritable(value)) return { allowed: false, reason: `unsupported path spelling: ${value}` };

  let literal = value;
  const segments = value.split(/[\\/]/);
  const wildcard = segments.findIndex(hasWildcard);
  if (wildcard !== -1 && !existsSync(normalizeDosPath(value, workspace))) {
    const alternatives = expandBraces(value);
    if (!alternatives) return { allowed: false, reason: `too many brace alternatives: ${value}` };
    if (alternatives.length > 1 || alternatives[0] !== value) {
      for (const alternative of alternatives) {
        const verdict = guardNativePath(profile, workspace, alternative, access, env);
        if (!verdict.allowed) return verdict;
      }
      return { allowed: true };
    }
    // `..` after a wildcard cannot be bounded lexically.
    if (segments.includes("..")) return { allowed: false, reason: `glob may escape the workspace: ${value}` };
    literal = segments.slice(0, wildcard).join("\\") || ".";
    if (/^[A-Za-z]:$/.test(literal)) literal += "\\";
  }

  const absolute = normalizeDosPath(literal, workspace);
  const root = normalizeDosPath(workspace, workspace);
  if (!pathInside(root, absolute)) {
    return { allowed: false, reason: `${absolute} is outside the sandbox workspace; use bash so lowbox can ask` };
  }
  const real = realTarget(absolute);
  const realRoot = realTarget(root);
  if (!real || !realRoot || !pathInside(realRoot, real)) {
    return { allowed: false, reason: `${absolute} links outside the sandbox workspace` };
  }
  const verdict = evaluateFilePolicy(profile, workspace, absolute, access, env);
  if (!verdict.allowed) return verdict;
  // Deny rules also apply to what a link inside the workspace points at.
  return evaluateFilePolicy(profile, workspace, win.join(root, win.relative(realRoot, real)), access, env);
}

const SELECTOR = /:(?:raw|img|conflicts|-?\d[\d+,-]*)$/i;

/** Path without read selectors; null for schemes the sandbox cannot mediate. */
export function stripReadSelector(value: string): string | null {
  if (/^(local|skill):\/\//i.test(value)) return value;
  if (/^([a-z][a-z0-9+.-]+:\/\/|www\.)/i.test(value)) return null;
  let out = value.replace(/\?[^\\/]*$/, "");
  while (SELECTOR.test(out)) out = out.replace(SELECTOR, "");
  return out;
}

const EDIT_PATH_KEYS: Record<string, true> = { path: true, paths: true, rename: true, move: true, move_to: true, file_path: true };
const SLOPPY_ROW_VERBS: Record<string, true> = { find: true, rep: true, repn: true, before: true, after: true };

/** Every file an `edit` call may touch, across replace, patch, hashline, apply_patch and sloppy formats. */
export function extractEditTargets(input: Record<string, unknown>): string[] {
  const targets = new Set<string>();
  const add = (value: string) => {
    const cleaned = value.trim().replace(/#[0-9A-Za-z]+$/, "");
    if (cleaned) targets.add(cleaned);
  };
  const scan = (patch: string) => {
    for (const line of patch.split(/\r?\n/)) {
      const file = /^\*\*\* (?:(?:Add|Update|Delete) File|Move to):\s*(.+)$/.exec(line);
      const hashline = /^\[(.+)\]\s*$/.exec(line) ?? /^¶\s*(.+)$/.exec(line);
      const move = /^MV\s+(.+)$/.exec(line);
      const sloppy = /^@@:([a-z_]+)\s+(\S.*)$/.exec(line);
      if (file) add(file[1]!);
      else if (hashline) add(hashline[1]!);
      else if (move) add(move[1]!);
      else if (sloppy && !Object.hasOwn(SLOPPY_ROW_VERBS, sloppy[1]!)) add(sloppy[2]!);
    }
  };
  const visit = (value: unknown, key: string) => {
    if (typeof value === "string") {
      if (Object.hasOwn(EDIT_PATH_KEYS, key)) add(value);
      else if (key === "input" || key === "_input" || key === "patch") scan(value);
    } else if (Array.isArray(value)) {
      for (const item of value) visit(item, key);
    } else if (value && typeof value === "object") {
      for (const [child, item] of Object.entries(value)) visit(item, child);
    }
  };
  visit(input, "");
  return [...targets];
}
