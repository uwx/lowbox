import { execFile } from "node:child_process";
import net from "node:net";
import { StringDecoder } from "node:string_decoder";
import { LowboxError } from "./errors.ts";

/** Nothing answered on the pipe: the broker is probably not running. */
export class BrokerUnreachableError extends LowboxError {}

const SID = /^S-1-\d+(-\d+)*$/;
let cachedSid: Promise<string> | undefined;

function run(file: string, args: string[]): Promise<string> {
  const { promise, resolve, reject } = Promise.withResolvers<string>();
  execFile(file, args, { windowsHide: true }, (error, stdout) => (error ? reject(error) : resolve(String(stdout))));
  return promise;
}

async function lookupSid(): Promise<string> {
  try {
    const out = await run("whoami.exe", ["/user", "/fo", "csv", "/nh"]);
    const last = out.trim().split(",").at(-1)?.replace(/"/g, "").trim() ?? "";
    if (SID.test(last)) return last;
  } catch {
    // fall through to PowerShell
  }
  try {
    const out = await run("powershell.exe", [
      "-NoProfile",
      "-NonInteractive",
      "-Command",
      "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
    ]);
    if (SID.test(out.trim())) return out.trim();
  } catch {
    // reported below
  }
  throw new LowboxError("cannot determine the current user SID; set LOWBOX_PIPE to the lowboxd pipe name");
}

export function currentUserSid(): Promise<string> {
  cachedSid ??= lookupSid().catch((error) => {
    cachedSid = undefined;
    throw error;
  });
  return cachedSid;
}

export function defaultPipeName(sid: string): string {
  return `\\\\.\\pipe\\lowbox-${sid}`;
}

export async function resolvePipe(explicit?: string): Promise<string> {
  return explicit || process.env.LOWBOX_PIPE || defaultPipeName(await currentUserSid());
}

/** Connect, retrying while the pipe is absent or busy. */
export async function connectPipe(pipe: string, timeoutMs = 2000): Promise<net.Socket> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      const { promise, resolve, reject } = Promise.withResolvers<net.Socket>();
      const socket = net.createConnection(pipe);
      const onError = (error: Error) => {
        socket.destroy();
        reject(error);
      };
      socket.once("error", onError);
      socket.once("connect", () => {
        socket.off("error", onError);
        resolve(socket);
      });
      return await promise;
    } catch (error) {
      const code = error instanceof Error && "code" in error ? error.code : undefined;
      if ((code !== "ENOENT" && code !== "EBUSY") || Date.now() >= deadline) {
        throw new BrokerUnreachableError(`lowbox broker not reachable at ${pipe}: ${String(error)}`);
      }
      const delay = Promise.withResolvers<void>();
      setTimeout(delay.resolve, 50);
      await delay.promise;
    }
  }
}

/** Split a byte stream into non-blank JSON lines. */
export function lineSplitter(onLine: (line: string) => void): (chunk: Buffer) => void {
  const decoder = new StringDecoder("utf8");
  let buffer = "";
  return (chunk) => {
    buffer += decoder.write(chunk);
    let start = 0;
    for (let end = buffer.indexOf("\n", start); end !== -1; end = buffer.indexOf("\n", start)) {
      const line = buffer.slice(start, end).replace(/\r$/, "");
      start = end + 1;
      if (line.trim()) onLine(line);
    }
    buffer = buffer.slice(start);
  };
}
