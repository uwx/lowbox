import { describe, expect, test } from "bun:test";
import { BrokerUnreachableError } from "@lowbox/client";
import { elevatedScript, type NetworkServicePlan, type NetworkServiceState, planNetworkService } from "../src/network-service.ts";
import type { Settings } from "../src/settings.ts";
import { harness } from "./harness.ts";

const directory = "C:\\Program Files\\lowbox";
const beside = `${directory}\\lowboxd.exe`;
const elsewhere = "C:\\Users\\me\\AppData\\Local\\lowbox\\bin\\lowboxd.exe";

test("the plan covers a missing or stopped service and a broker it would refuse", () => {
  const plan = (state: NetworkServiceState) => planNetworkService(state);
  expect(plan({ directory, running: true, brokers: [] })).toBeUndefined();
  expect(plan({ directory, running: true, brokers: [beside.toUpperCase()] })).toBeUndefined();
  expect(plan({ running: false, brokers: [] })).toEqual({ install: true, start: false, restart: false });
  expect(plan({ running: false, brokers: [elsewhere] })).toEqual({ install: true, start: false, restart: true });
  expect(plan({ directory, running: false, brokers: [beside] })).toEqual({ install: false, start: true, restart: false });
  expect(plan({ directory, running: true, brokers: [elsewhere] })).toEqual({ install: false, start: false, restart: true });
});

test("a folder name cannot break out of the elevated script", () => {
  const script = elevatedScript({ install: true, start: false, restart: false }, "C:\\it's\u2019; calc");
  expect(script).toContain("$source = 'C:\\it''s\u2019\u2019; calc'");
});

/** A machine whose service state changes only through `apply`. */
function machine(state: NetworkServiceState, over: Partial<Settings> = {}, confirm = true) {
  const applied: Array<[NetworkServicePlan, string]> = [];
  const spawned: string[] = [];
  const h = harness({ networkMode: "filtered", lowboxdPath: elsewhere, ...over }, { confirm }, (client) => ({
    networkService: {
      query: async () => state,
      apply: async (plan, source) => {
        applied.push([plan, source]);
        state = { directory, running: true, brokers: [] };
      },
    },
    connect: async () => {
      if (!spawned.length) throw new BrokerUnreachableError("lowbox broker not reachable");
      return client;
    },
    spawnBroker: async (settings) => void spawned.push(settings.lowboxdPath),
  }));
  const asked = () => h.log.filter((call) => call.kind === "confirm").map((call) => call.title);
  return { h, applied, spawned, asked };
}

describe("filtered networking", () => {
  test("offers to install the service, then runs the broker beside it", async () => {
    const m = machine({ running: false, brokers: [elsewhere] });
    await m.h.command("start");
    expect(m.asked()).toEqual(["Create lowbox sandbox?", "Install the lowbox network service?"]);
    expect(m.applied).toEqual([
      [{ install: true, start: false, restart: true }, "C:\\Users\\me\\AppData\\Local\\lowbox\\bin"],
    ]);
    expect(m.spawned).toEqual([beside]);
    expect(m.h.fake.named("sandboxCreate")).toHaveLength(1);
  });

  test("offers to start a stopped service", async () => {
    const m = machine({ directory, running: false, brokers: [] });
    await m.h.command("start");
    expect(m.asked()).toContain("Start the lowbox network service?");
    expect(m.h.fake.named("sandboxCreate")).toHaveLength(1);
  });

  test("declining changes nothing and creates no sandbox", async () => {
    const m = machine({ running: false, brokers: [] });
    let answers = 0;
    m.h.rawContext.ui.confirm = async () => answers++ === 0;
    await m.h.command("start");
    expect(m.applied).toEqual([]);
    expect(m.spawned).toEqual([]);
    expect(m.h.fake.named("sandboxCreate")).toEqual([]);
    expect(JSON.stringify(m.h.log)).toContain("cancelled");
  });

  test("other network modes never ask about it", async () => {
    const m = machine({ running: false, brokers: [] }, { networkMode: "full" });
    await m.h.command("start");
    expect(m.asked()).toEqual(["Create lowbox sandbox?"]);
    expect(m.applied).toEqual([]);
  });
});
