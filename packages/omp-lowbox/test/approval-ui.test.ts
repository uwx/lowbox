import { describe, expect, test } from "bun:test";
import { LowboxError } from "@lowbox/client";
import { createApprovalController } from "../src/approval-ui.ts";
import type { ApprovalMode } from "../src/settings.ts";
import { approvalRequest, fakeClient, fakeContext } from "./harness.ts";

function setup(answer: string | undefined, mode: ApprovalMode = "prompt") {
  const fake = fakeClient();
  const context = fakeContext({ select: answer });
  const controller = createApprovalController({
    getClient: () => fake.client,
    getSandboxId: () => "sb_1",
    getContext: () => context.ctx,
    settings: () => ({ approvalMode: mode }),
  });
  fake.client.onNotification(controller.handleNotification);
  const request = async (over = {}) => {
    fake.notify("approval.request", approvalRequest(over));
    await controller.pump();
  };
  return { fake, context, controller, request, responses: () => fake.named("approvalRespond") };
}

describe("decisions", () => {
  for (const [label, decision] of [
    ["Allow once", "allow_once"],
    ["Allow for session", "allow_session"],
    ["Allow always", "allow_always"],
    ["Deny", "deny"],
    ["Deny for session", "deny_session"],
    [undefined, "deny"],
    ["something else", "deny"],
  ] as const) {
    test(`${label ?? "dismissed"} → ${decision}`, async () => {
      const h = setup(label);
      await h.request();
      expect(h.responses()).toEqual([{ request_id: "ap_1", decision }]);
    });
  }

  test("parent folder widens to the parent glob", async () => {
    const h = setup("Allow parent folder (always)");
    await h.request();
    expect(h.responses()).toEqual([{ request_id: "ap_1", decision: "allow_always", widen_to: "D:/data/project/**" }]);
  });

  test("no widening for protected parents, registry keys or summaries", async () => {
    const h = setup("Allow once");
    await h.request({ request_id: "a", target: "D:\\file.txt" });
    await h.request({ request_id: "b", kind: "registry", target: "HKCU\\Software\\X" });
    await h.request({ request_id: "c", summary: true, count: 3 });
    const labels = h.context.log.map((call) => call.options!.map((o) => o.label));
    expect(labels[0]).not.toContain("Allow parent folder (always)");
    expect(labels[1]).not.toContain("Allow parent folder (always)");
    expect(labels[2]).toEqual(["Allow all for session", "Deny all"]);
  });

  test("a rejected widen retries without it", async () => {
    const h = setup("Allow parent folder (always)");
    const respond = h.fake.client.approvalRespond;
    h.fake.client.approvalRespond = async (params) => {
      await respond(params);
      if (params.widen_to) throw new LowboxError("widening refused", -32602);
    };
    await h.request();
    expect(h.responses()).toEqual([
      { request_id: "ap_1", decision: "allow_always", widen_to: "D:/data/project/**" },
      { request_id: "ap_1", decision: "allow_always" },
    ]);
  });
});

test("an unanswered request is denied, although omp's own timeout picks the highlighted option", async () => {
  const h = setup(undefined);
  h.context.fake.ui.select = (_title, options, dialog) => {
    const { promise, resolve } = Promise.withResolvers<string | undefined>();
    if (dialog?.timeout) setTimeout(() => resolve(options[0]!.label), dialog.timeout);
    dialog?.signal?.addEventListener("abort", () => resolve(undefined));
    return promise;
  };
  await h.request({ deadline: new Date(Date.now() + 60).toISOString() });
  expect(h.responses()).toEqual([{ request_id: "ap_1", decision: "deny" }]);
});

test("headless sessions deny and warn", async () => {
  const h = setup("Allow once");
  h.context.fake.hasUI = false;
  h.context.ctx.hasUI = false;
  await h.request();
  expect(h.responses()).toEqual([{ request_id: "ap_1", decision: "deny" }]);
  expect(h.context.log.map((c) => c.kind)).toEqual(["notify"]);
});

test("approvalMode deny answers without asking; external leaves it pending", async () => {
  const deny = setup("Allow once", "deny");
  await deny.request();
  expect(deny.responses()).toEqual([{ request_id: "ap_1", decision: "deny" }]);
  expect(deny.context.log).toEqual([]);

  const external = setup("Allow once", "external");
  await external.request();
  expect(external.responses()).toEqual([]);
  expect(external.context.log).toEqual([]);
});

test("other sandboxes and already resolved requests are never prompted", async () => {
  const h = setup("Allow once");
  h.fake.notify("approval.resolved", { request_id: "ap_2", decision: "deny", by: "cli" });
  await h.request({ request_id: "ap_2" });
  await h.request({ request_id: "ap_3", sandbox_id: "sb_other" });
  expect(h.context.log).toEqual([]);
  expect(h.responses()).toEqual([]);
});
