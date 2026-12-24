import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { findPythons, parsePyList, sandboxCanRead } from "../src/index.ts";

test("py launcher output lists its default first, in old and new formats", () => {
  const output = [
    " -V:3.12          C:\\Program Files\\Python312\\python.exe",
    " -V:3.11 *        C:\\Python311\\python.exe",
    " -3.9-64        D:\\py 39\\python.exe",
    "No runtimes match",
  ].join("\r\n");
  expect(parsePyList(output)).toEqual([
    "C:\\Python311\\python.exe",
    "C:\\Program Files\\Python312\\python.exe",
    "D:\\py 39\\python.exe",
  ]);
});

describe.skipIf(process.platform !== "win32")("python detection", () => {
  const base = mkdtempSync(path.join(tmpdir(), "lowbox-python-"));
  afterAll(() => rmSync(base, { recursive: true, force: true }));
  const install = (name: string, ...files: string[]) => {
    const dir = path.join(base, name);
    mkdirSync(dir);
    for (const file of ["python.exe", ...files]) writeFileSync(path.join(dir, file), "");
    return dir;
  };

  test("aliases, virtual environments and old versions are passed over", () => {
    const good = install("good", "python3.dll", "python310.dll");
    const dirs = [install("alias"), install("old", "python3.dll", "python37.dll"), good, good.toUpperCase()];
    expect(findPythons({ PATH: dirs.join(";") })).toEqual([path.join(good, "python.exe")]);
    expect(findPythons({ PATH: "" })).toEqual([]);
  });

  test("sandboxes can read Windows' and the user's files, not another folder's", () => {
    const file = path.join(install("private"), "python.exe");
    expect(sandboxCanRead("C:\\Windows\\System32\\cmd.exe", {})).toBe(true);
    expect(sandboxCanRead(file, { USERPROFILE: base })).toBe(true);
    expect(sandboxCanRead(file, { USERPROFILE: `${base}-other` })).toBe(false);
  });
});
