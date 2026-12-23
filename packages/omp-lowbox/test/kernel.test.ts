/** Runs the real cell driver in a local Python behind a fake `spawnExec`. */
import { afterEach, describe, expect, test } from "bun:test";
import { spawn, spawnSync } from "node:child_process";
import type { ExecHandle, ExecStartParams, OutputChunk } from "@lowbox/client";
import type { CompletionRequest } from "../src/completion.ts";
import { harness } from "./harness.ts";

const python = Bun.which("python");
const running: Array<() => void> = [];
afterEach(() => running.splice(0).forEach((kill) => kill()));

async function localExec(params: ExecStartParams): Promise<ExecHandle> {
  const [file, ...args] = params.argv!;
  const child = spawn(file!, args, { windowsHide: true });
  running.push(() => child.kill());
  const listeners: Array<(chunk: OutputChunk) => void> = [];
  let seq = 0;
  for (const stream of ["stdout", "stderr"] as const) {
    // One byte-sized slice at a time would be slow; 7 still splits markers and lines.
    child[stream].on("data", (data: Buffer) => {
      for (let i = 0; i < data.length; i += 7) {
        for (const listener of listeners) listener({ stream, data: data.subarray(i, i + 7), seq: ++seq });
      }
    });
  }
  const exit = new Promise<{ exec_id: string; code: number; reason: string; cpu_ms: number; peak_mem_mb: number }>(
    (resolve) =>
      child.once("exit", (code) => resolve({ exec_id: "ex", code: code ?? 1, reason: "exited", cpu_ms: 0, peak_mem_mb: 0 })),
  );
  return {
    execId: "ex",
    pid: child.pid!,
    write: async (data) => void child.stdin.write(data),
    closeStdin: async () => void child.stdin.end(),
    resize: async () => {},
    kill: async () => void child.kill(),
    wait: () => exit,
    onOutput: (handler) => {
      listeners.push(handler);
      return () => {};
    },
  };
}

async function sandbox(complete: (request: CompletionRequest) => Promise<unknown> = async () => "") {
  const h = harness({ pythonPath: python! }, {}, (client) => ({
    connect: async () => ({ ...client, spawnExec: localExec }),
    complete,
  }));
  await h.command("start");
  const cell = async (code: string, extra: object = {}) => {
    const result = await h.tool("sandbox_eval", { code, ...extra });
    return { ...result, text: result.content[0]!.text.replaceAll("\r\n", "\n") };
  };
  return { ...h, cell };
}

describe.skipIf(!python || spawnSync(python, ["--version"]).status !== 0)("sandbox_eval", () => {
  test("keeps variables, awaits, and prints the last expression", async () => {
    const h = await sandbox();
    expect(h.activeTools()).toContain("sandbox_eval");
    expect((await h.cell("x = 6\nprint('set')")).text).toBe("set\n");
    expect((await h.cell("import asyncio\nawait asyncio.sleep(0)\nx * 7")).text).toBe("42\n");
    expect((await h.cell("y = 1")).text).toBe("(no output)");
  });

  test("an error fails the cell and keeps the process", async () => {
    const h = await sandbox();
    await h.cell("x = 1");
    const failed = await h.cell("print('before')\nraise ValueError('boom')");
    expect(failed.text).toContain("before");
    expect(failed.text).toContain("ValueError: boom");
    expect(failed.text).not.toContain("<string>");
    expect(failed.details).toEqual({ failed: true });
    expect((await h.cell("x")).text).toBe("1\n");
  });

  test("child programs cannot read the protocol, and their output is returned", async () => {
    const h = await sandbox();
    const run = await h.cell(
      "import subprocess, sys\n" +
        "subprocess.run([sys.executable, '-c', 'import sys; print(repr(sys.stdin.read()))']).returncode",
    );
    expect(run.text).toBe("''\n0\n");
    expect((await h.cell("'next cell'")).text).toBe("'next cell'\n");
  });

  test("completion and judge are answered by omp, and images reach the model", async () => {
    const requests: CompletionRequest[] = [];
    const h = await sandbox(async (request) => {
      requests.push(request);
      return request.schema ? { answer: true } : "reply é";
    });
    const run = await h.cell("print(completion('hi', model='smol'))\njudge([1], 'is it a list?')");
    expect(run.text).toBe("reply é\nTrue\n");
    expect(requests.map((r) => [r.model, !!r.schema])).toEqual([
      ["smol", false],
      ["smol", true],
    ]);
    const image = await h.cell("display(b'\\x89PNG' + bytes(100))");
    expect(image.content[1]).toMatchObject({ type: "image", mimeType: "image/png" });
  });

  test("bad helper calls raise inside the cell, and requests are capped", async () => {
    let calls = 0;
    const h = await sandbox(async () => ++calls);
    expect((await h.cell("completion('x', model='huge')")).text).toContain("completion model must be");
    const capped = await h.cell("for i in range(30): completion('x')");
    expect(capped.text).toContain("at most 20 model requests");
    expect(calls).toBeLessThanOrEqual(20);
  });

  test("a timeout stops the process; the next cell starts a fresh one", async () => {
    const h = await sandbox();
    await h.cell("x = 1");
    await expect(h.cell("import time\nprint('going', flush=True)\ntime.sleep(30)", { timeout: 1 })).rejects.toThrow(
      "variables are lost",
    );
    expect((await h.cell("'x' in globals()")).text).toBe("False\n");
  });

  test("reset discards variables", async () => {
    const h = await sandbox();
    await h.cell("x = 1");
    expect((await h.cell("'x' in globals()", { reset: true })).text).toBe("False\n");
  });
});
