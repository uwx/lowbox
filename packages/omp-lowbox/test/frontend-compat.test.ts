/** RPC-UI hosts (Paseo) only render select/confirm/notify, and close cards on abort. */
import { describe, expect, test } from "bun:test";
import { approvalRequest, harness, type UiCall } from "./harness.ts";

describe.skipIf(process.platform !== "win32")("RPC-UI frontend", () => {
  test("approvals are select questions that are cancelled when resolved elsewhere", async () => {
    const h = harness();
    const shown = Promise.withResolvers<UiCall["dialog"]>();
    // Behaves like OMP: the pending select settles with undefined when its signal aborts.
    h.rawContext.ui.select = async (_title, _options, dialog) => {
      const answer = Promise.withResolvers<string | undefined>();
      dialog!.signal!.addEventListener("abort", () => answer.resolve(undefined));
      shown.resolve(dialog);
      return answer.promise;
    };
    await h.command("start");
    h.fake.notify("approval.request", approvalRequest());
    const dialog = await shown.promise;
    // omp would answer a dialog timeout with the highlighted "Allow once".
    expect(dialog!.timeout).toBeUndefined();
    expect(dialog!.signal!.aborted).toBe(false);
    h.fake.notify("approval.resolved", { request_id: "ap_1", decision: "deny", by: "cli" });
    expect(dialog!.signal!.aborted).toBe(true);
    await h.emit("session_shutdown");
    expect(h.fake.named("approvalRespond")).toEqual([]);
  });

  test("daemon host tools are blocked unless the user allowed them", async () => {
    const blocked = harness();
    await blocked.command("start");
    const allowed = harness({ allowHostTools: ["create_agent"] });
    await allowed.command("start");
    for (const name of ["create_agent", "browser_open", "task"]) {
      expect(blocked.toolCall(name, {})?.block).toBe(true);
    }
    expect(allowed.toolCall("create_agent", {})).toBeUndefined();
    expect(allowed.toolCall("browser_open", {})?.block).toBe(true);
  });

  test("approval tiers keep the frontend's permission modes meaningful", () => {
    const h = harness();
    expect(h.tools.get("bash")!.approval).toBe("exec");
    expect(h.tools.get("lowbox_design_sandbox")!.approval).toBe("write");
  });
});
