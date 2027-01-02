import { spawn } from "node:child_process";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import net from "node:net";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const conformance = new URL("../../conformance/", import.meta.url);
export const cases = JSON.parse(readFileSync(new URL("cases.json", conformance), "utf8"));

/** Starts the shared test servers; `stop()` closes them. */
export async function startServers() {
  const python = process.env.MARSHAL_PYTHON ?? "python3";
  const child = spawn(python, [fileURLToPath(new URL("server.py", conformance))], {
    stdio: ["pipe", "pipe", "inherit"],
  });
  const lines = createInterface({ input: child.stdout });
  const line = await Promise.race([
    once(lines, "line").then(([first]) => first),
    once(child, "exit").then(() => {
      throw new Error("the conformance server did not start; set MARSHAL_PYTHON");
    }),
  ]);
  const stop = async () => {
    child.stdin.end();
    await once(child, "exit");
  };
  return { ...JSON.parse(line), stop };
}

/**
 * A transport that answers from `reply(path, sent)` and records every request.
 * `reply` returns an object (sent as 200) or throws.
 */
export function fakeTransport(reply) {
  const sent = [];
  return {
    sent,
    paths: () => sent.map((r) => r.path.split("/").at(-1)),
    async post(path, body, options) {
      const request = { path, body: JSON.parse(body), options };
      sent.push(request);
      return { status: 200, body: JSON.stringify(await reply(path, request)) };
    },
  };
}

export const allow = (path, { body }) => ({ decision: "allow", reason: "ok", result: body.result });

/**
 * A raw keep-alive server. `behave(n, requestsOnThisSocket)` says what to do
 * with the n-th request: "reply", "close" or "ignore".
 */
export async function rawServer(behave) {
  const state = { requests: [], sockets: 0 };
  const open = new Set();
  const server = net.createServer((socket) => {
    state.sockets++;
    open.add(socket);
    let buffer = "";
    let onSocket = 0;
    socket.on("error", () => {});
    socket.on("data", (data) => {
      buffer += data.toString("latin1");
      for (;;) {
        const head = buffer.indexOf("\r\n\r\n");
        if (head < 0) return;
        const length = Number(/content-length: (\d+)/i.exec(buffer)?.[1] ?? 0);
        if (buffer.length < head + 4 + length) return;
        state.requests.push(buffer.split(" ")[1]);
        buffer = buffer.slice(head + 4 + length);
        const action = behave(state.requests.length, ++onSocket);
        if (action === "close") return socket.destroy();
        if (action === "reply") {
          const body = '{"decision":"allow","result":1,"model":"m"}';
          socket.write(`HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\n\r\n${body}`);
        }
      }
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const close = () => {
    for (const socket of open) socket.destroy();
    server.close();
  };
  return { url: `http://127.0.0.1:${server.address().port}`, state, close };
}
