import type net from "node:net";
import { StringDecoder } from "node:string_decoder";
import { LowboxError } from "./errors.ts";
import { connectPipe, lineSplitter, resolvePipe } from "./pipe.ts";
import {
  type ApprovalListResult,
  type ApprovalRespondParams,
  type DesktopInputParams,
  type DesktopScreenshot,
  type ScreenshotSource,
  type ExecExit,
  type ExecOutputEvent,
  type ExecStartParams,
  type ExecStartResult,
  type ExecWaitParams,
  type GrantAddParams,
  type GrantAddResult,
  type GrantListResult,
  type HelloResult,
  METHODS,
  type Notification,
  NOTIFICATIONS,
  type PtySpec,
  type SandboxCreateParams,
  type SandboxCreateResult,
  type SandboxDestroyParams,
  type SandboxInfo,
} from "./protocol.ts";

export { LowboxError } from "./errors.ts";

export interface LowboxClientOptions {
  pipe?: string;
  clientName?: string;
  version?: number;
  wants?: Array<"approve" | "observe">;
  connectTimeoutMs?: number;
}

export interface OutputChunk {
  stream: ExecOutputEvent["stream"];
  data: Buffer;
  seq: number;
}

export interface ExecHandle {
  execId: string;
  pid: number;
  write(data: Uint8Array): Promise<void>;
  closeStdin(): Promise<void>;
  resize(size: PtySpec): Promise<void>;
  kill(tree?: boolean): Promise<void>;
  wait(): Promise<ExecExit>;
  /** Replays chunks already received, then streams new ones. */
  onOutput(handler: (chunk: OutputChunk) => void): () => void;
}

export interface RunExecOptions {
  stdin?: Uint8Array | string;
  keepStdin?: boolean;
  signal?: AbortSignal;
  onOutput?: (chunk: OutputChunk) => void;
}

export interface RunExecResult {
  execId: string;
  exit: ExecExit;
  stdout: Buffer;
  stderr: Buffer;
  /** All streams in broker sequence order. */
  output: Buffer;
}

interface Pending {
  resolve(value: unknown): void;
  reject(error: Error): void;
}

interface ExecSink {
  notify(n: Notification): void;
  fail(error: Error): void;
}

/** How long to wait for `exec.exit` (which follows all output) after `exec.wait` answered. */
const EXIT_EVENT_GRACE_MS = 500;

export class LowboxClient {
  hello: HelloResult | undefined;
  closed = false;

  #socket: net.Socket;
  #nextId = 1;
  #pending = new Map<number, Pending>();
  #handlers = new Set<(n: Notification) => void>();
  #execs = new Map<string, ExecSink>();
  /** Exec events that arrived before `exec.start` returned the id. */
  #backlog: Notification[] = [];
  #starting = 0;

  private constructor(socket: net.Socket) {
    this.#socket = socket;
    socket.on("data", lineSplitter((line) => this.#onLine(line)));
    socket.on("error", () => this.#fail());
    socket.on("end", () => this.#fail());
    socket.on("close", () => this.#fail());
  }

  static async connect(options: LowboxClientOptions = {}): Promise<LowboxClient> {
    const pipe = await resolvePipe(options.pipe);
    const client = new LowboxClient(await connectPipe(pipe, options.connectTimeoutMs));
    try {
      client.hello = await client.request<HelloResult>(METHODS.hello, {
        client: options.clientName ?? "lowbox-ts",
        version: options.version ?? 1,
        wants: options.wants ?? [],
      });
    } catch (error) {
      client.close();
      throw error;
    }
    return client;
  }

  onNotification(handler: (n: Notification) => void): () => void {
    this.#handlers.add(handler);
    return () => this.#handlers.delete(handler);
  }

  request<T>(method: string, params: unknown): Promise<T> {
    if (this.closed) return Promise.reject(new LowboxError("connection closed"));
    const id = this.#nextId++;
    const { promise, resolve, reject } = Promise.withResolvers<unknown>();
    this.#pending.set(id, { resolve, reject });
    this.#socket.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    // The broker's response shape is fixed per method by the protocol.
    return promise as Promise<T>;
  }

  sandboxCreate(params: SandboxCreateParams): Promise<SandboxCreateResult> {
    return this.request(METHODS.sandboxCreate, params);
  }
  sandboxDestroy(params: SandboxDestroyParams): Promise<unknown> {
    return this.request(METHODS.sandboxDestroy, params);
  }
  async sandboxList(): Promise<SandboxInfo[]> {
    return (await this.request<{ sandboxes: SandboxInfo[] }>(METHODS.sandboxList, {})).sandboxes;
  }
  execStart(params: ExecStartParams): Promise<ExecStartResult> {
    return this.request(METHODS.execStart, params);
  }
  execWrite(execId: string, data: Uint8Array): Promise<unknown> {
    const encoded = Buffer.from(data.buffer, data.byteOffset, data.byteLength).toString("base64");
    return this.request(METHODS.execWrite, { exec_id: execId, data: encoded });
  }
  execCloseStdin(execId: string): Promise<unknown> {
    return this.request(METHODS.execCloseStdin, { exec_id: execId });
  }
  execResize(execId: string, size: PtySpec): Promise<unknown> {
    return this.request(METHODS.execResize, { exec_id: execId, ...size });
  }
  execKill(execId: string, tree = true): Promise<unknown> {
    return this.request(METHODS.execKill, { exec_id: execId, tree });
  }
  execWait(params: ExecWaitParams): Promise<ExecExit> {
    return this.request(METHODS.execWait, params);
  }
  grantList(sandboxId: string): Promise<GrantListResult> {
    return this.request(METHODS.grantList, { sandbox_id: sandboxId });
  }
  grantAdd(params: GrantAddParams): Promise<GrantAddResult> {
    return this.request(METHODS.grantAdd, params);
  }
  grantRevoke(grantId: string): Promise<unknown> {
    return this.request(METHODS.grantRevoke, { grant_id: grantId });
  }
  approvalList(sandboxId?: string): Promise<ApprovalListResult> {
    return this.request(METHODS.approvalList, sandboxId ? { sandbox_id: sandboxId } : {});
  }
  approvalRespond(params: ApprovalRespondParams): Promise<unknown> {
    return this.request(METHODS.approvalRespond, params);
  }

  /** Own-session hosts only (`mxc-session`, `windows-sandbox`). */
  desktopScreenshot(sandboxId: string, source?: ScreenshotSource): Promise<DesktopScreenshot> {
    return this.request(METHODS.desktopScreenshot, { sandbox_id: sandboxId, source });
  }
  desktopInput(params: DesktopInputParams): Promise<unknown> {
    return this.request(METHODS.desktopInput, params);
  }

  async spawnExec(params: ExecStartParams): Promise<ExecHandle> {
    const chunks: OutputChunk[] = [];
    const listeners = new Set<(chunk: OutputChunk) => void>();
    const exited = Promise.withResolvers<ExecExit>();
    // The rejection is surfaced through `wait()`; avoid an unhandled one if nobody waits.
    exited.promise.catch(() => {});
    let done = false;

    this.#starting++;
    let started: ExecStartResult;
    try {
      started = await this.execStart(params);
      const execId = started.exec_id;
      const finish = (exit: ExecExit) => {
        if (done) return;
        done = true;
        this.#execs.delete(execId);
        exited.resolve(exit);
      };
      const sink: ExecSink = {
        notify: (n) => {
          if (n.method === NOTIFICATIONS.execExit) return finish(n.params as ExecExit);
          const event = n.params as ExecOutputEvent;
          const chunk = { stream: event.stream, data: Buffer.from(event.data, "base64"), seq: event.seq };
          chunks.push(chunk);
          for (const listener of listeners) listener(chunk);
        },
        fail: (error) => exited.reject(error),
      };
      this.#execs.set(execId, sink);
      for (const n of this.#backlog) {
        const event = n.params as ExecOutputEvent | ExecExit;
        if (event.exec_id === execId) sink.notify(n);
      }
      if (!done) {
        this.execWait({ exec_id: execId }).then(
          (exit) => setTimeout(() => finish(exit), EXIT_EVENT_GRACE_MS).unref(),
          (error: Error) => exited.reject(error),
        );
      }
    } finally {
      if (--this.#starting === 0) this.#backlog = [];
    }

    const execId = started.exec_id;
    return {
      execId,
      pid: started.pid,
      write: async (data) => void (await this.execWrite(execId, data)),
      closeStdin: async () => void (await this.execCloseStdin(execId)),
      resize: async (size) => void (await this.execResize(execId, size)),
      kill: async (tree = true) => void (await this.execKill(execId, tree)),
      wait: () => exited.promise,
      onOutput: (handler) => {
        for (const chunk of chunks) handler(chunk);
        listeners.add(handler);
        return () => listeners.delete(handler);
      },
    };
  }

  /** Run a command to completion. Never answers approvals. */
  async runExec(params: ExecStartParams, options: RunExecOptions = {}): Promise<RunExecResult> {
    options.signal?.throwIfAborted();
    const handle = await this.spawnExec(params);
    const chunks: OutputChunk[] = [];
    handle.onOutput((chunk) => {
      chunks.push(chunk);
      options.onOutput?.(chunk);
    });
    // Kill/stdin failures mean the process is already gone; `wait()` reports the outcome.
    const abort = () => void handle.kill(true).catch(() => {});
    if (options.signal?.aborted) abort();
    options.signal?.addEventListener("abort", abort, { once: true });
    try {
      if (params.stdin !== "null") {
        try {
          if (options.stdin !== undefined) await handle.write(Buffer.from(options.stdin));
          if (!options.keepStdin) await handle.closeStdin();
        } catch (error) {
          if (this.closed) throw error;
        }
      }
      const exit = await handle.wait();
      const ordered = chunks.toSorted((a, b) => a.seq - b.seq);
      const join = (keep: (chunk: OutputChunk) => boolean) =>
        Buffer.concat(ordered.filter(keep).map((chunk) => chunk.data));
      return {
        execId: handle.execId,
        exit,
        stdout: join((c) => c.stream !== "stderr"),
        stderr: join((c) => c.stream === "stderr"),
        output: join(() => true),
      };
    } finally {
      options.signal?.removeEventListener("abort", abort);
    }
  }

  close(): void {
    this.#fail();
    this.#socket.destroy();
  }

  #fail(): void {
    if (this.closed) return;
    this.closed = true;
    const error = new LowboxError("connection closed");
    for (const pending of this.#pending.values()) pending.reject(error);
    this.#pending.clear();
    for (const sink of this.#execs.values()) sink.fail(error);
    this.#execs.clear();
  }

  #onLine(line: string): void {
    let message: {
      id?: number;
      result?: unknown;
      error?: { code: number; message: string; data?: unknown };
      method?: string;
      params?: unknown;
    };
    try {
      message = JSON.parse(line);
    } catch {
      return;
    }
    if (!message || typeof message !== "object") return;
    if (typeof message.id === "number") {
      const pending = this.#pending.get(message.id);
      if (!pending) return;
      this.#pending.delete(message.id);
      const error = message.error;
      if (error) pending.reject(new LowboxError(error.message, error.code, error.data));
      else pending.resolve(message.result);
      return;
    }
    if (typeof message.method !== "string") return;
    const n = message as Notification;
    if (n.method === NOTIFICATIONS.execOutput || n.method === NOTIFICATIONS.execExit) {
      const event = n.params as ExecOutputEvent | ExecExit;
      const sink = this.#execs.get(event.exec_id);
      if (sink) sink.notify(n);
      else if (this.#starting > 0) this.#backlog.push(n);
    }
    for (const handler of this.#handlers) handler(n);
  }
}

/** Incrementally decode interleaved stdout/stderr chunks without splitting UTF-8 sequences. */
export function outputDecoder(): (chunk: OutputChunk) => string {
  const decoders = new Map<string, StringDecoder>();
  return (chunk) => {
    let decoder = decoders.get(chunk.stream);
    if (!decoder) decoders.set(chunk.stream, (decoder = new StringDecoder("utf8")));
    return decoder.write(chunk.data);
  };
}
