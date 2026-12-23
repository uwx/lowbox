import net from "node:net";
import { lineSplitter } from "../src/pipe.ts";

export interface FakeRequest {
  id: number;
  method: string;
  params: Record<string, unknown>;
}

export interface FakeConnection {
  reply(id: number, result: unknown): void;
  error(id: number, code: number, message: string): void;
  notify(method: string, params: unknown): void;
  raw(line: string): void;
}

let counter = 0;

export function pipeName(): string {
  return `\\\\.\\pipe\\lowbox-ts-test-${process.pid}-${++counter}`;
}

/** A scripted lowboxd: `hello` is answered automatically. */
export async function fakeBroker(handler: (request: FakeRequest, conn: FakeConnection) => void, name = pipeName()) {
  const requests: FakeRequest[] = [];
  const sockets = new Set<net.Socket>();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    const send = (message: unknown) => socket.write(`${JSON.stringify(message)}\n`);
    const conn: FakeConnection = {
      reply: (id, result) => send({ jsonrpc: "2.0", id, result }),
      error: (id, code, message) => send({ jsonrpc: "2.0", id, error: { code, message } }),
      notify: (method, params) => send({ jsonrpc: "2.0", method, params }),
      raw: (line) => socket.write(`${line}\n`),
    };
    socket.on(
      "data",
      lineSplitter((line) => {
        const request: FakeRequest = JSON.parse(line);
        requests.push(request);
        if (request.method === "hello") conn.reply(request.id, { server_version: "t", features: [], granted: [] });
        else handler(request, conn);
      }),
    );
  });
  const listening = Promise.withResolvers<void>();
  server.listen(name, listening.resolve);
  await listening.promise;
  return {
    name,
    requests,
    close() {
      for (const socket of sockets) socket.destroy();
      server.close();
    },
  };
}
