import { expect, test } from "bun:test";
import { DEFAULT_SETTINGS, parseSettings } from "../src/settings.ts";

test("empty input gives the defaults", () => {
  expect(parseSettings({})).toEqual({ ...DEFAULT_SETTINGS });
});

test("splits lists, keeps spaces in roots and rejects invalid values", () => {
  const settings = parseSettings({
    tools: "git, es",
    readRoots: "C:/Program Files/X/**;D:/y/**\nE:/z/**",
    networkAllow: "a:1, b:2 c:3",
    allowHostTools: "",
    host: "docker",
    approvalMode: "yes",
    approvalTimeoutMs: "5",
    autoStart: "true",
    ownSession: "maybe",
  });
  expect(settings.tools).toEqual(["git", "es"]);
  expect(settings.readRoots).toEqual(["C:/Program Files/X/**", "D:/y/**", "E:/z/**"]);
  expect(settings.networkAllow).toEqual(["a:1", "b:2", "c:3"]);
  expect(settings.allowHostTools).toEqual([]);
  expect([settings.host, settings.approvalMode, settings.approvalTimeoutMs]).toEqual(["local", "prompt", 1000]);
  expect([settings.autoStart, settings.ownSession]).toEqual([true, false]);
});
