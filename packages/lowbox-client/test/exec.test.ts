import { describe, expect, test } from "bun:test";
import { LowboxClient } from "../src/index.ts";
import { fakeBroker, type FakeConnection } from "./fake-broker.ts";

const b64 = (text: string) => Buffer.from(text).toString("base64");
const exit = (over: object = {}) => ({ exec_id: "ex", code: 0, reason: "exited", cpu_ms: 1, peak_mem_mb: 1, ...over });
const output = (conn: FakeConnection, stream: string, text: string, seq: number) =>
  conn.notify("exec.output", { exec_id: "ex", stream, data: b64(text), seq });

describe.skipIf(process.platform !== "win32")("exec", () => {
  test("keeps output that precedes the start response and orders it by seq", async () => {
    const broker = await fakeBroker((request, conn) => {
      if (request.method === "exec.start") {
        output(conn, "stdout", "two ", 2);
        conn.reply(request.id, { exec_id: "ex", pid: 7 });
        output(conn, "stdout", "one ", 1);
        output(conn, "stderr", "err", 3);
      } else if (request.method === "exec.close_stdin") {
        conn.reply(request.id, { ok: true });
        conn.notify("exec.exit", exit({ code: 3 }));
      } else if (request.method === "exec.write") conn.reply(request.id, { ok: true });
    });
    const client = await LowboxClient.connect({ pipe: broker.name });
    const seen: string[] = [];
    const result = await client.runExec(
      { sandbox_id: "sb", argv: ["x"], stdin: "pipe" },
      { stdin: "in", onOutput: (c) => seen.push(c.data.toString()) },
    );
    expect(result.stdout.toString()).toBe("one two ");
    expect(result.stderr.toString()).toBe("err");
    expect(result.output.toString()).toBe("one two err");
    expect(seen).toEqual(["two ", "one ", "err"]);
    expect(result.exit.code).toBe(3);
    expect(broker.requests.find((r) => r.method === "exec.write")!.params.data).toBe(b64("in"));
    client.close();
    broker.close();
  });

  test("falls back to exec.wait when no exit event arrives, and leaves a null stdin alone", async () => {
    const broker = await fakeBroker((request, conn) => {
      if (request.method === "exec.start") conn.reply(request.id, { exec_id: "ex", pid: 7 });
      else if (request.method === "exec.wait") conn.reply(request.id, exit({ reason: "timeout", code: 1 }));
    });
    const client = await LowboxClient.connect({ pipe: broker.name });
    const result = await client.runExec({ sandbox_id: "sb", argv: ["x"], stdin: "null" });
    expect(result.exit.reason).toBe("timeout");
    expect(broker.requests.map((r) => r.method)).not.toContain("exec.close_stdin");
    client.close();
    broker.close();
  });

  test("abort kills the process tree and reports the killed exit", async () => {
    const abort = new AbortController();
    const broker = await fakeBroker((request, conn) => {
      if (request.method === "exec.start") conn.reply(request.id, { exec_id: "ex", pid: 7 });
      else if (request.method === "exec.close_stdin") {
        conn.reply(request.id, { ok: true });
        abort.abort();
      } else if (request.method === "exec.kill") {
        conn.reply(request.id, { ok: true });
        conn.notify("exec.exit", exit({ reason: "killed", code: 1 }));
      }
    });
    const client = await LowboxClient.connect({ pipe: broker.name });
    const result = await client.runExec({ sandbox_id: "sb", argv: ["x"] }, { signal: abort.signal });
    expect(result.exit.reason).toBe("killed");
    expect(broker.requests.find((r) => r.method === "exec.kill")!.params).toEqual({ exec_id: "ex", tree: true });
    client.close();
    broker.close();
  });

  test("losing the broker fails a running command", async () => {
    let broker!: Awaited<ReturnType<typeof fakeBroker>>;
    broker = await fakeBroker((request, conn) => {
      if (request.method === "exec.start") conn.reply(request.id, { exec_id: "ex", pid: 7 });
      else if (request.method === "exec.close_stdin") broker.close();
    });
    const client = await LowboxClient.connect({ pipe: broker.name });
    // Not `expect().rejects`: bun 1.2 blocks the loop there, starving the in-process fake broker.
    const failure = await client.runExec({ sandbox_id: "sb", argv: ["x"] }).catch((e: unknown) => String(e));
    expect(failure).toContain("connection closed");
  });
});
