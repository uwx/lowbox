/** Host side of the persistent Python process behind `sandbox_eval`. */
import { readFileSync } from "node:fs";
import { StringDecoder } from "node:string_decoder";
import { LowboxError, type ExecHandle } from "@lowbox/client";
import type { LowboxClientLike } from "./types.ts";

const DRIVER = readFileSync(new URL("./kernel.py", import.meta.url), "utf8");
const MARK = "\x1e";

export interface CellImage {
  type: "image";
  data: string;
  mimeType: string;
}

export interface CellResult {
  output: string;
  images: CellImage[];
  failed: boolean;
}

export interface CellOptions {
  signal?: AbortSignal;
  timeoutMs: number;
  /** Output as it arrives. */
  onText(chunk: string): void;
  /** A helper the cell asks omp to run; the result goes back into the cell. */
  onCall(method: string, args: unknown, signal: AbortSignal): Promise<unknown>;
}

interface Running extends CellOptions {
  images: CellImage[];
  cancelled: AbortController;
  finish(failed: boolean): void;
  fail(error: Error): void;
}

type Message =
  | { type: "call"; method: string; args: unknown }
  | { type: "image"; mime: string; data: string }
  | { type: "done"; failed: boolean };

export class Kernel {
  /** Set once the process is gone; its variables are lost. */
  dead = false;
  #handle: ExecHandle;
  #cell: Running | undefined;
  #queue: Promise<unknown> = Promise.resolve();
  /** An unfinished protocol line. */
  #message: string | undefined;

  private constructor(handle: ExecHandle) {
    this.#handle = handle;
    const decoders = { stdout: new StringDecoder("utf8"), stderr: new StringDecoder("utf8") };
    handle.onOutput((chunk) => {
      if (chunk.stream === "stderr") this.#cell?.onText(decoders.stderr.write(chunk.data));
      else this.#receive(decoders.stdout.write(chunk.data));
    });
    const gone = (error: Error) => {
      this.dead = true;
      this.#cell?.fail(error);
    };
    handle.wait().then(
      (exit) => gone(new LowboxError(`the sandbox Python process exited with code ${exit.code}`)),
      gone,
    );
  }

  static async start(client: LowboxClientLike, sandboxId: string, python: string, cwd: string): Promise<Kernel> {
    const handle = await client.spawnExec({
      sandbox_id: sandboxId,
      // -B: caching bytecode beside library files would raise an approval request per module.
      // -S: the driver adds site-packages itself, without folders outside this Python.
      argv: [python, "-S", "-B", "-u", "-X", "utf8", "-c", DRIVER],
      cwd,
      stdin: "pipe",
      // The kernel lives as long as the sandbox; each cell has its own limit.
      timeout_ms: 0,
    });
    return new Kernel(handle);
  }

  /** Runs one cell. A timeout or abort kills the process, since a cell cannot be interrupted. */
  run(code: string, options: CellOptions): Promise<CellResult> {
    const next = this.#queue.then(() => this.#run(code, options));
    this.#queue = next.catch(() => {});
    return next;
  }

  async kill(): Promise<void> {
    if (this.dead) return;
    this.dead = true;
    await this.#handle.kill(true).catch(() => {});
  }

  async #run(code: string, options: CellOptions): Promise<CellResult> {
    if (this.dead) throw new LowboxError("the sandbox Python process has exited; run the cell again");
    const done = Promise.withResolvers<boolean>();
    let output = "";
    const cell: Running = {
      ...options,
      onText: (chunk) => {
        output += chunk;
        options.onText(chunk);
      },
      images: [],
      cancelled: new AbortController(),
      finish: done.resolve,
      fail: done.reject,
    };
    this.#cell = cell;
    const stop = (reason: string) => {
      cell.fail(new LowboxError(`${reason}; the Python process was stopped and its variables are lost`));
      void this.kill();
    };
    const timer = setTimeout(() => stop(`the cell exceeded ${options.timeoutMs / 1000}s`), options.timeoutMs);
    const abort = () => stop("the cell was aborted");
    options.signal?.addEventListener("abort", abort, { once: true });
    try {
      if (options.signal?.aborted) abort();
      else this.#send({ type: "cell", code }).catch(done.reject);
      const failed = await done.promise;
      return { output, images: cell.images, failed };
    } catch (error) {
      throw new LowboxError(`${output}${output && "\n"}${error instanceof Error ? error.message : String(error)}`);
    } finally {
      clearTimeout(timer);
      options.signal?.removeEventListener("abort", abort);
      cell.cancelled.abort();
      this.#cell = undefined;
    }
  }

  #send(message: object): Promise<void> {
    return this.#handle.write(Buffer.from(`${JSON.stringify(message)}\n`));
  }

  /** Separates protocol lines from whatever else the cell printed. */
  #receive(text: string): void {
    while (text) {
      if (this.#message === undefined) {
        const start = text.indexOf(MARK);
        const plain = start === -1 ? text : text.slice(0, start);
        if (plain) this.#cell?.onText(plain);
        if (start === -1) return;
        this.#message = "";
        text = text.slice(start + 1);
      }
      const end = text.indexOf("\n");
      if (end === -1) {
        this.#message += text;
        return;
      }
      const line = this.#message + text.slice(0, end);
      this.#message = undefined;
      text = text.slice(end + 1);
      this.#handle_message(line);
    }
  }

  #handle_message(line: string): void {
    const cell = this.#cell;
    if (!cell) return;
    let message: Message;
    try {
      message = JSON.parse(line) as Message;
    } catch {
      // Sandboxed code printed the marker itself.
      cell.onText(line);
      return;
    }
    if (message.type === "done") cell.finish(!!message.failed);
    else if (message.type === "image") {
      cell.images.push({ type: "image", data: String(message.data), mimeType: String(message.mime) });
    } else if (message.type === "call") {
      void cell
        .onCall(String(message.method), message.args, cell.cancelled.signal)
        .then(
          (value) => ({ type: "reply", ok: true, value }),
          (error: unknown) => ({ type: "reply", ok: false, error: String(error) }),
        )
        .then((reply) => (this.#cell === cell ? this.#send(reply) : undefined))
        .catch(cell.fail);
    }
  }
}
