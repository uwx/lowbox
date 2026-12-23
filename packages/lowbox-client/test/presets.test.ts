import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { resolveToolPresets } from "../src/index.ts";

describe.skipIf(process.platform !== "win32")("tool presets", () => {
  const base = mkdtempSync(path.join(tmpdir(), "lowbox-presets-"));
  const file = (...parts: string[]) => {
    const full = path.join(base, ...parts);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, "");
    return full;
  };
  file("Git", "cmd", "git.exe");
  const bash = file("Git", "bin", "bash.exe");
  file("home", ".gitconfig");
  const es = file("tools", "es.exe");
  afterAll(() => rmSync(base, { recursive: true, force: true }));
  const env = { PATH: path.join(base, "Git", "cmd"), USERPROFILE: path.join(base, "home") };
  const slashed = (p: string) => p.replaceAll("\\", "/");

  test("git grants its install root and config and exposes bundled bash", () => {
    const found = resolveToolPresets(["git"], { env, host: "local" });
    expect(found.readRoots).toEqual([slashed(path.join(base, "home", ".gitconfig")), `${slashed(path.join(base, "Git"))}/**`]);
    expect(found.shellPath).toBe(bash);
  });

  test("explicit tool paths are searched first", () => {
    const found = resolveToolPresets(["es"], { env, host: "mxc-session", toolPaths: { es } });
    expect(found.readRoots).toEqual([`${slashed(path.join(base, "tools"))}/**`]);
  });

  test("a missing executable names the preset and what was searched", () => {
    expect(() => resolveToolPresets(["godot"], { env, host: "local" })).toThrow(/godot.*not found.*searched/);
    expect(() => resolveToolPresets(["nope"], { env, host: "local" })).toThrow("unknown tool preset");
  });

  test("guest hosts discover nothing on the host", () => {
    expect(resolveToolPresets(["godot", "git"], { env, host: "windows-container" }).readRoots).toEqual([]);
  });
});
