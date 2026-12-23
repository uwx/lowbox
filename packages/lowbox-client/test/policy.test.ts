import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import {
  buildProfile,
  extractEditTargets,
  globMatch,
  guardNativePath,
  pathInside,
  stripReadSelector,
} from "../src/index.ts";

describe("globs and selectors", () => {
  test("* stays in one segment, ** crosses them, case-insensitive", () => {
    expect(globMatch("C:/ws/*.ts", "c:\\WS\\a.ts")).toBe(true);
    expect(globMatch("C:/ws/*.ts", "C:/ws/sub/a.ts")).toBe(false);
    expect(globMatch("C:/ws/**", "C:/ws/sub/a.ts")).toBe(true);
    expect(globMatch("C:/ws/**", "C:/ws")).toBe(true);
    expect(globMatch("**/.env", "C:/ws/.env")).toBe(true);
    expect(globMatch("**/{a,b}.[tj]s", "C:/x/b.js")).toBe(true);
  });

  test("pathInside is lexical and drive aware", () => {
    expect(pathInside("C:\\ws", "c:/ws/a/../b")).toBe(true);
    expect(pathInside("C:\\ws", "C:\\ws\\..\\other")).toBe(false);
    expect(pathInside("C:\\ws", "C:\\ws2")).toBe(false);
    expect(pathInside("C:\\ws", "D:\\ws")).toBe(false);
  });

  test("read selectors are peeled and remote schemes refused", () => {
    expect(stripReadSelector("C:\\a.ts:5-16,30:raw")).toBe("C:\\a.ts");
    expect(stripReadSelector("a.ts:-60")).toBe("a.ts");
    expect(stripReadSelector("db.sqlite?q=select 1")).toBe("db.sqlite");
    expect(stripReadSelector("local://plan.md:3")).toBe("local://plan.md:3");
    expect(stripReadSelector("https://x/y")).toBeNull();
    expect(stripReadSelector("www.example.com")).toBeNull();
    expect(stripReadSelector("ssh://h/p")).toBeNull();
  });

  test("edit targets cover every patch dialect, including rename destinations", () => {
    expect(extractEditTargets({ path: "a", edits: [{ rename: "b" }] })).toEqual(["a", "b"]);
    expect(
      extractEditTargets({ input: "*** Begin Patch\n*** Update File: a\n*** Move to: b\n*** Delete File: c\n+*** Add File: no" }),
    ).toEqual(["a", "b", "c"]);
    expect(extractEditTargets({ input: "[src/a.ts#1A2B]\nPUT 1.=1:\n+x\nMV ../b.ts\n¶c.ts#FFFF" })).toEqual([
      "src/a.ts",
      "../b.ts",
      "c.ts",
    ]);
    expect(extractEditTargets({ input: "@@:open x.ts\n@@:find\nold\n@@:rep\n\\@@:open no\n@@:open ../y.ts" })).toEqual([
      "x.ts",
      "../y.ts",
    ]);
    expect(extractEditTargets({ input: "nothing here" })).toEqual([]);
  });
});

describe.skipIf(process.platform !== "win32")("guardNativePath", () => {
  const base = mkdtempSync(path.join(tmpdir(), "lowbox-policy-"));
  const workspace = path.join(base, "ws dir");
  const outside = path.join(base, "outside");
  mkdirSync(path.join(workspace, "src"), { recursive: true });
  mkdirSync(outside);
  writeFileSync(path.join(outside, "secret"), "s");
  symlinkSync(outside, path.join(workspace, "link"), "junction");
  symlinkSync(path.join(base, "gone"), path.join(workspace, "dangling"), "junction");
  afterAll(() => rmSync(base, { recursive: true, force: true }));

  const profile = buildProfile({ workspace, workspaceAccess: "read-write", deny: ["**/.env"] });
  const verdict = (value: string, access: "read" | "write" = "read") =>
    guardNativePath(profile, workspace, value, access).allowed;

  test("allows workspace paths and globs", () => {
    for (const value of [".", "src/a.ts", path.join(workspace, "new.txt"), "src/**/*.{ts,js}", "*"]) {
      expect([value, verdict(value, "read")]).toEqual([value, true]);
    }
    expect(verdict("src/new.ts", "write")).toBe(true);
  });

  test("refuses escapes by any spelling", () => {
    for (const value of [
      "..",
      "../outside/secret",
      path.join(outside, "secret"),
      "C:\\",
      "~/x",
      "@C:/x",
      ":C:/x",
      "/c/Users",
      "\\\\server\\share",
      "c:relative",
      "file:///C:/x",
      "src/*/../../..",
      "{..,src}/x",
      "src/{a,../..}/x",
      ".{.,x}/outside",
      "{C:/Windows,src}/*",
      "link/secret",
      "link/*",
      "dangling/file",
    ]) {
      expect([value, verdict(value)]).toEqual([value, false]);
    }
  });

  test("deny rules and read-only workspaces win", () => {
    expect(verdict("src/.env")).toBe(false);
    const readOnly = buildProfile({ workspace, workspaceAccess: "read-only" });
    expect(guardNativePath(readOnly, workspace, "src/a.ts", "read").allowed).toBe(true);
    expect(guardNativePath(readOnly, workspace, "src/a.ts", "write").reason).toContain("read-only");
  });
});
