import { describe, expect, test } from "bun:test";
import { harness } from "./harness.ts";

const design = { rationale: "need sdk", read: ["D:/sdk/**"], write: ["D:/out/**"] };

describe.skipIf(process.platform !== "win32")("lowbox_design_sandbox", () => {
  test("shows the whole design first and creates nothing when declined", async () => {
    const h = harness({}, { confirm: false });
    const result = await h.tool("lowbox_design_sandbox", design);
    expect(result.details).toEqual({ created: false, cancelled: true });
    expect(h.fake.named("sandboxCreate")).toEqual([]);
    const summary = h.log[0]!.message!;
    for (const part of ["need sdk", "D:/sdk/**", "D:/out/**", "Host: local", "read-write", "Network: none"]) {
      expect(summary).toContain(part);
    }
  });

  test("creates with the confirmed policy", async () => {
    const h = harness();
    const result = await h.tool("lowbox_design_sandbox", design);
    const [params] = h.fake.named("sandboxCreate") as Array<{ policy: string; workspace: string }>;
    const policy = JSON.parse(params!.policy);
    expect(params!.workspace).toBe(h.ctx.cwd);
    expect(policy.filesystem.read).toContain("D:/sdk/**");
    expect(policy.filesystem.write).toContain("D:/out/**");
    expect(result.details).toMatchObject({ created: true, sandboxId: "sb_1" });
  });

  test("replacing destroys the old sandbox only after the new one exists", async () => {
    const h = harness();
    await h.tool("lowbox_design_sandbox", design);
    await h.tool("lowbox_design_sandbox", design);
    expect(h.fake.calls.map(([name]) => name)).toEqual(["sandboxCreate", "sandboxCreate", "sandboxDestroy"]);
    expect(h.fake.named("sandboxDestroy")).toEqual([{ sandbox_id: "sb_1", keep_home: false }]);
  });

  test("a failed replacement keeps the old sandbox", async () => {
    const h = harness();
    await h.tool("lowbox_design_sandbox", design);
    h.fake.client.sandboxCreate = async () => {
      throw new Error("host unavailable");
    };
    await expect(h.tool("lowbox_design_sandbox", design)).rejects.toThrow("host unavailable");
    expect(h.fake.named("sandboxDestroy")).toEqual([]);
    expect(h.toolCall("eval", {})?.block).toBe(true);
  });

  test("requires an interactive session", async () => {
    const h = harness();
    h.ctx.hasUI = false;
    await expect(h.tool("lowbox_design_sandbox", design)).rejects.toThrow("interactive OMP session");
  });
});
