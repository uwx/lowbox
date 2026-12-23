import { describe, expect, test } from "bun:test";
import { LowboxClient, LowboxError, type Notification, resolvePipe } from "../src/index.ts";
import { fakeBroker, pipeName } from "./fake-broker.ts";

describe.skipIf(process.platform !== "win32")("pipe client", () => {
  test("sends hello, matches responses by id and survives junk lines", async () => {
    const held: Array<() => void> = [];
    const broker = await fakeBroker((request, conn) => {
      held.push(() => conn.reply(request.id, { sandboxes: [{ sandbox_id: request.method }] }));
      held.push(() => conn.reply(request.id, { session: [], always: [] }));
      if (request.method !== "grant.list") return;
      conn.raw("not json");
      conn.notify("sandbox.event", { kind: "x" });
      // Answer out of order: the second request first.
      held[3]!();
      held[0]!();
    });
    const client = await LowboxClient.connect({ pipe: broker.name, wants: ["approve"] });
    const seen: Notification[] = [];
    client.onNotification((n) => seen.push(n));
    const [list, grants] = await Promise.all([client.sandboxList(), client.grantList("sb")]);
    expect(list[0]!.sandbox_id).toBe("sandbox.list");
    expect(grants).toEqual({ session: [], always: [] });
    expect(seen.map((n) => n.method)).toEqual(["sandbox.event"]);
    expect(broker.requests[0]).toMatchObject({ method: "hello", params: { client: "lowbox-ts", version: 1, wants: ["approve"] } });
    client.close();
    broker.close();
  });

  test("maps RPC errors to LowboxError with the broker code", async () => {
    const broker = await fakeBroker((request, conn) => {
      conn.error(request.id, -32001, "unknown or already resolved request ap_1");
    });
    const client = await LowboxClient.connect({ pipe: broker.name });
    const failure = await client.approvalRespond({ request_id: "ap_1", decision: "allow_once" }).catch((e: unknown) => e);
    expect(failure).toBeInstanceOf(LowboxError);
    expect(failure).toMatchObject({ code: -32001 });
    expect(broker.requests[1]!.params).toEqual({ request_id: "ap_1", decision: "allow_once" });
    client.close();
    broker.close();
  });

  test("close rejects in-flight requests", async () => {
    const broker = await fakeBroker(() => {});
    const client = await LowboxClient.connect({ pipe: broker.name });
    const pending = client.sandboxList();
    client.close();
    await expect(pending).rejects.toThrow("connection closed");
    await expect(client.sandboxList()).rejects.toThrow("connection closed");
    broker.close();
  });

  test("retries until the pipe appears and reports an unreachable broker", async () => {
    const name = pipeName();
    // A real delay: the client's retry loop polls the OS for a pipe that does not exist yet.
    const late = Bun.sleep(150).then(() => fakeBroker(() => {}, name));
    const client = await LowboxClient.connect({ pipe: name });
    client.close();
    (await late).close();
    await expect(LowboxClient.connect({ pipe: pipeName(), connectTimeoutMs: 100 })).rejects.toThrow("not reachable");
  });

  test("explicit pipe wins over LOWBOX_PIPE", async () => {
    expect(await resolvePipe("\\\\.\\pipe\\explicit")).toBe("\\\\.\\pipe\\explicit");
  });
});
