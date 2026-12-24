/** Finds Python installations on the host. */
import { execFileSync } from "node:child_process";
import { readdirSync } from "node:fs";
import path from "node:path";
import { lookupEnv } from "./policy.ts";
import { isFile, pathDirectories } from "./presets.ts";

const win = path.win32;

function capture(file: string, args: string[]): string {
  try {
    return execFileSync(file, args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 5000,
      windowsHide: true,
    });
  } catch {
    return "";
  }
}

/** Interpreters in `py -0p` output, the launcher's default (`*`) first. */
export function parsePyList(output: string): string[] {
  const found = output.split(/\r?\n/).flatMap((line) => {
    const file = /[A-Za-z]:\\.*\.exe(?=\s*$)/.exec(line)?.[0];
    return file ? [{ file, preferred: /\s\*\s/.test(line) }] : [];
  });
  return [...found.filter((p) => p.preferred), ...found.filter((p) => !p.preferred)].map((p) => p.file);
}

/**
 * Whether `executable` is a full CPython 3.8+ installation. The versioned DLL is
 * absent beside Store aliases, virtual environments and MinGW builds, none of
 * which run from their own folder alone.
 */
function isInstallation(executable: string): boolean {
  if (!isFile(executable)) return false;
  try {
    return readdirSync(win.dirname(executable)).some((name) => {
      const minor = /^python3(\d+)\.dll$/i.exec(name)?.[1];
      return minor !== undefined && Number(minor) >= 8;
    });
  } catch {
    return false;
  }
}

/** Usable Pythons: `python.exe` on PATH, then those the `py` launcher on PATH knows. */
export function findPythons(env: NodeJS.ProcessEnv): string[] {
  const dirs = pathDirectories(env);
  const launcher = dirs.map((dir) => win.join(dir, "py.exe")).find(isFile);
  const found = [
    ...dirs.map((dir) => win.join(dir, "python.exe")),
    ...(launcher ? parsePyList(capture(launcher, ["-0p"])) : []),
  ];
  const seen = new Set<string>();
  return found.filter((file) => {
    const key = win.normalize(file).toLowerCase();
    return !seen.has(key) && !!seen.add(key) && isInstallation(file);
  });
}

/**
 * Whether sandboxed processes can run `executable`: the user's own files, which
 * the broker can grant, or files open to all AppContainers (S-1-15-2-1).
 */
export function sandboxCanRead(executable: string, env: NodeJS.ProcessEnv): boolean {
  const file = win.normalize(executable);
  const home = lookupEnv(env, "USERPROFILE");
  if (home && file.toLowerCase().startsWith(`${win.normalize(home).replace(/\\+$/, "").toLowerCase()}\\`)) return true;
  const icacls = win.join(lookupEnv(env, "SystemRoot") || "C:\\Windows", "System32", "icacls.exe");
  // icacls names the file only on a match; its other text is localized.
  return capture(icacls, [file, "/findsid", "*S-1-15-2-1"]).toLowerCase().includes(file.toLowerCase());
}
