import { expect, test } from "bun:test";
import { harness } from "./harness.ts";

async function started(over = {}) {
  const h = harness(over);
  await h.command("start");
  return h;
}

test("nothing is blocked without a sandbox", () => {
  const h = harness();
  expect(h.toolCall("eval", {})).toBeUndefined();
  expect(h.toolCall("read", { path: "C:\\Windows\\win.ini" })).toBeUndefined();
});

test.skipIf(process.platform !== "win32")("host tools are blocked while sandboxed unless allowed", async () => {
  const h = await started({ allowHostTools: ["web_search"] });
  for (const name of ["eval", "task", "browser", "computer", "create_agent", "browser_open", "mcp__x", "lsp"]) {
    expect([name, h.toolCall(name, {})?.block]).toEqual([name, true]);
  }
  for (const name of ["bash", "todo", "ask", "wait", "lowbox_design_sandbox", "web_search"]) {
    expect([name, h.toolCall(name, {})]).toEqual([name, undefined]);
  }
});

test.skipIf(process.platform !== "win32")("native file tools stay inside the workspace", async () => {
  const h = await started();
  const blocked = (tool: string, input: object) => h.toolCall(tool, input)?.block === true;
  expect(blocked("read", { path: "a.txt:1-5" })).toBe(false);
  expect(blocked("read", { path: "local://plan.md" })).toBe(false);
  expect(blocked("read", { path: "skill://sbox" })).toBe(false);
  expect(blocked("glob", { path: "src/**/*.ts;local://x" })).toBe(false);
  expect(blocked("glob", {})).toBe(false);
  expect(blocked("grep", { pattern: "x" })).toBe(false);
  expect(blocked("write", { path: "[a.txt#1A2B]" })).toBe(false);
  expect(blocked("edit", { input: "*** Begin Patch\n*** Update File: a.ts\n*** End Patch" })).toBe(false);

  expect(blocked("read", { path: "C:\\Windows\\win.ini" })).toBe(true);
  expect(blocked("read", { path: "https://example.com" })).toBe(true);
  expect(blocked("read", { path: "agent://x" })).toBe(true);
  expect(blocked("read", {})).toBe(true);
  expect(blocked("glob", { path: "src;../x" })).toBe(true);
  expect(blocked("grep", { paths: ["src", "src,C:/Windows"] })).toBe(true);
  expect(blocked("grep", { path: "src ~/secrets" })).toBe(true);
  expect(blocked("find", { path: ".." })).toBe(true);
  expect(blocked("write", { path: "../x" })).toBe(true);
  expect(blocked("write", { path: ".omp/plugin-overrides.json" })).toBe(true);
  expect(blocked("edit", { input: "[a.ts#1A2B]\nMV ../../b.ts" })).toBe(true);
  expect(blocked("edit", { input: "@@:open ../x\n@@:find\na" })).toBe(true);
  expect(blocked("edit", { input: "garbage" })).toBe(true);
});

test.skipIf(process.platform !== "win32")("read-only and deny rules apply to native tools", async () => {
  const h = await started({ workspaceAccess: "read-only", denyRoots: ["**/.env"] });
  expect(h.toolCall("write", { path: "a.txt" })?.reason).toContain("read-only");
  expect(h.toolCall("edit", { path: "a.txt" })?.block).toBe(true);
  // Session-local scratch files are not the workspace.
  expect(h.toolCall("write", { path: "local://notes.md" })).toBeUndefined();
  expect(h.toolCall("read", { path: ".env" })?.reason).toContain("deny rule");
  expect(h.toolCall("read", { path: "a.txt" })).toBeUndefined();
});
