import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { buildProfileFromDesignInput, buildProfileFromSettings } from "../src/profile-builder.ts";
import { DEFAULT_SETTINGS, type Settings } from "../src/settings.ts";

const ctx = {
  cwd: "C:\\ws",
  env: { SystemRoot: "C:\\Windows", ProgramFiles: "Z:\\none", USERPROFILE: "C:\\Users\\me", PATH: "" },
};
const settings = (over: Partial<Settings> = {}): Settings => ({ ...DEFAULT_SETTINGS, tools: [], ...over });

describe("settings profile", () => {
  test("read-only workspace, protected .omp and cmd fallback", () => {
    const built = buildProfileFromSettings(settings({ workspaceAccess: "read-only" }), ctx);
    expect(built.profile.filesystem.write).toEqual(["${SANDBOX_HOME}/**"]);
    expect(built.profile.filesystem.deny).toContain("${WORKSPACE}/.omp/**");
    expect(built.shell).toEqual({ kind: "cmd", executable: "C:\\Windows\\System32\\cmd.exe", args: ["/d", "/s", "/c"] });
    expect(built.profile.approval_timeout_ms).toBe(120_000);
  });

  test("ownSession picks an MXC session with its own desktop", () => {
    const built = buildProfileFromSettings(settings({ ownSession: true }), ctx);
    expect([built.profile.host.kind, built.profile.ui.desktop]).toEqual(["mxc-session", "inherit"]);
  });

  test("PATH holds only Windows and granted tools, and registry misses never prompt", () => {
    const { profile } = buildProfileFromSettings(settings(), ctx);
    expect(profile.env.inherit).not.toContain("PATH");
    expect(profile.env.set.PATH).toBe(
      "C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\Wbem;C:\\Windows\\System32\\WindowsPowerShell\\v1.0",
    );
    expect(profile.registry.on_denied).toBe("deny");
  });

  test("auto uses Git Bash only where msys can run", () => {
    const withBash = { ...ctx, env: { ...ctx.env, PATH: import.meta.dir } };
    writeFileSync(path.join(import.meta.dir, "bash.exe"), "");
    try {
      expect(buildProfileFromSettings(settings(), withBash).shell.kind).toBe("cmd");
      expect(buildProfileFromSettings(settings({ tier: "restricted" }), withBash).shell.kind).toBe("bash");
    } finally {
      rmSync(path.join(import.meta.dir, "bash.exe"));
    }
  });

  test("an MSYS bash is refused where it cannot run, another bash is not", () => {
    const root = mkdtempSync(path.join(tmpdir(), "lowbox-msys-"));
    try {
      for (const dir of ["Git/bin", "Git/usr/bin", "other"]) mkdirSync(path.join(root, dir), { recursive: true });
      writeFileSync(path.join(root, "Git/usr/bin/msys-2.0.dll"), "");
      const git = path.join(root, "Git", "bin", "bash.exe");
      for (const shellPath of [git, path.join(root, "Git", "usr", "bin", "bash.exe")]) {
        expect(() => buildProfileFromSettings(settings({ shellPath }), ctx)).toThrow("cannot run in the appcontainer tier");
      }
      expect(buildProfileFromSettings(settings({ shellPath: git, tier: "restricted" }), ctx).shell.kind).toBe("bash");
      const other = path.join(root, "other", "bash.exe");
      expect(buildProfileFromSettings(settings({ shellPath: other }), ctx).shell.executable).toBe(other);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("busybox is the bash of AppContainer tiers and only its file is granted", () => {
    const local = mkdtempSync(path.join(tmpdir(), "lowbox-busybox-"));
    const busybox = path.join(local, "lowbox", "bin", "busybox.exe");
    try {
      mkdirSync(path.dirname(busybox), { recursive: true });
      writeFileSync(busybox, "");
      const withBusybox = { ...ctx, env: { ...ctx.env, LOCALAPPDATA: local } };
      for (const shell of ["auto", "bash"] as const) {
        const built = buildProfileFromSettings(settings({ shell }), withBusybox);
        expect(built.shell).toEqual({ kind: "bash", executable: busybox, args: ["sh", "-c"], busybox: true });
        expect(built.profile.filesystem.read.filter((rule) => rule.includes("lowbox/bin"))).toEqual([
          busybox.replaceAll("\\", "/"),
        ]);
      }
      expect(buildProfileFromSettings(settings({ shell: "cmd" }), withBusybox).shell.kind).toBe("cmd");
      expect(buildProfileFromSettings(settings({ tier: "restricted" }), withBusybox).shell.busybox).toBeUndefined();
    } finally {
      rmSync(local, { recursive: true, force: true });
    }
  });

  test("git uses busybox as its shell and keeps the user's configuration", () => {
    const root = mkdtempSync(path.join(tmpdir(), "lowbox-git-"));
    try {
      const files = ["Git/cmd/git.exe", "Git/mingw64/bin/git.exe", "local/lowbox/bin/busybox.exe", "home/.gitconfig"];
      for (const file of files) {
        mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
        writeFileSync(path.join(root, file), "");
      }
      const env = {
        ...ctx.env,
        PATH: path.join(root, "Git", "cmd"),
        LOCALAPPDATA: path.join(root, "local"),
        USERPROFILE: path.join(root, "home"),
      };
      const { set } = buildProfileFromSettings(settings({ tools: ["git"] }), { ...ctx, env }).profile.env;
      const dirs = set.PATH!.split(";");
      const at = (dir: string) => dirs.indexOf(path.join(root, dir));
      expect(at("local/lowbox/bin/sh")).toBeGreaterThan(0);
      expect(at("Git/mingw64/bin")).toBeGreaterThan(at("local/lowbox/bin/sh"));
      expect(at("Git/cmd")).toBeGreaterThan(at("Git/mingw64/bin"));
      expect(set).toMatchObject({
        HOME: "${SANDBOX_HOME}",
        USERPROFILE: "${SANDBOX_HOME}",
        GIT_CONFIG_GLOBAL: path.join(root, "home", ".gitconfig"),
        MSYSTEM: "MINGW64",
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("shell selection", () => {
    expect(buildProfileFromSettings(settings({ shell: "powershell" }), ctx).shell.kind).toBe("powershell");
    const explicit = buildProfileFromSettings(settings({ shellPath: "D:\\Git\\bin\\bash.exe" }), ctx);
    expect(explicit.shell).toMatchObject({ kind: "bash", args: ["-c"] });
    expect(explicit.profile.filesystem.read).toContain("D:/Git/**");
    expect(() => buildProfileFromSettings(settings({ shell: "bash" }), ctx)).toThrow("busybox");
    expect(() => buildProfileFromSettings(settings({ shell: "bash", tier: "restricted" }), ctx)).toThrow("no bash.exe");
  });

  test("invalid roots fail before anything is created", () => {
    expect(() => buildProfileFromSettings(settings({ readRoots: ["C:/**"] }), ctx)).toThrow("drive root");
  });
});

describe("design input", () => {
  test("overlays the settings without dropping configured denies", () => {
    const built = buildProfileFromDesignInput(
      {
        rationale: "run godot",
        name: "my godot!",
        workspace: "c:/ws",
        read: ["D:/Godot/**"],
        deny: ["**/*.key"],
        networkMode: "filtered",
        networkAllow: ["godotengine.org:443"],
        timeoutMs: 5000,
        approvalTimeoutMs: 9000,
        tier: "lpac",
      },
      settings({ denyRoots: ["**/.env"], allowHostTools: ["web_search"] }),
      ctx,
    );
    expect(built.profile.sandbox).toMatchObject({ name: "my-godot", tier: "lpac" });
    expect(built.profile.filesystem.deny).toEqual(["${WORKSPACE}/.omp/**", "**/.env", "**/*.key"]);
    expect(built.profile.process.default_timeout_ms).toBe(5000);
    expect(built.profile.approvals.timeout_ms).toBe(9000);
    expect(built.summary).toContain("run godot");
    expect(built.summary).toContain("D:/Godot/**");
    expect(built.summary).toContain("godotengine.org:443");
    expect(built.summary).toContain("allowed OUTSIDE the sandbox: web_search");
  });

  test("another workspace is refused", () => {
    expect(() => buildProfileFromDesignInput({ rationale: "r", workspace: "C:\\other" }, settings(), ctx)).toThrow(
      "workspace must be the OMP session cwd",
    );
  });
});
