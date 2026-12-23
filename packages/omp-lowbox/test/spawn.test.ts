import { expect, test } from "bun:test";
import { BrokerUnreachableError, LowboxError } from "@lowbox/client";
import { harness } from "./harness.ts";

test("an unreachable broker is started once, then connected to", async () => {
  const attempts: Array<number | undefined> = [];
  let spawned = 0;
  const h = harness({}, {}, (client) => ({
    connect: async (options) => {
      attempts.push(options.connectTimeoutMs);
      if (!spawned) throw new BrokerUnreachableError("lowbox broker not reachable");
      return client;
    },
    spawnBroker: async () => void spawned++,
  }));
  await h.command("start");
  expect(spawned).toBe(1);
  expect(attempts).toEqual([undefined, 15_000]);
  expect(h.fake.named("sandboxCreate")).toHaveLength(1);
});

test("nothing is started with autoSpawn off or for other connection errors", async () => {
  for (const [autoSpawn, error] of [
    [false, new BrokerUnreachableError("lowbox broker not reachable")],
    [true, new LowboxError("hello refused")],
  ] as const) {
    let spawned = 0;
    const h = harness({ autoSpawn }, {}, () => ({
      connect: async () => {
        throw error;
      },
      spawnBroker: async () => void spawned++,
    }));
    await h.command("start").catch(() => {});
    expect(spawned).toBe(0);
    expect(h.fake.named("sandboxCreate")).toHaveLength(0);
  }
});
