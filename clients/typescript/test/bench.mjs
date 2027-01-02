// What the client adds over a bare request. Run: npm run build && node test/bench.mjs
// Rounds alternate, so a busy machine slows both sides alike.
import http from "node:http";
import { Marshal } from "../dist/index.js";
import { rawServer, startServers } from "./helpers.mjs";

const servers = await startServers();
const stub = await rawServer(() => "reply");
const call = { principal: "test/bench", tool: "search", arguments: { q: "parcels", limit: 10 } };

async function measure(label, url, token) {
  const marshal = new Marshal({ url, token });
  const agent = new http.Agent({ keepAlive: true });
  const raw = (path, body) =>
    new Promise((resolve, reject) => {
      const bytes = Buffer.from(JSON.stringify(body));
      const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json", "Content-Length": bytes.length };
      const request = http.request(url + path, { method: "POST", agent, headers }, (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () => resolve(JSON.parse(Buffer.concat(chunks))));
      });
      request.on("error", reject);
      request.end(bytes);
    });
  const sides = {
    "raw authorize": () => raw("/v1/tools/authorize", call),
    "client authorize": () => marshal.authorize(call),
    "raw x3": async () => {
      await raw("/v1/tools/authorize", call);
      await raw("/v1/tools/outcome", { ...call, success: true, latency_ms: 0.1 });
      await raw("/v1/tools/result", { ...call, result: 1 });
    },
    "client guard": () => marshal.guard(call, () => 1),
  };
  const times = Object.fromEntries(Object.keys(sides).map((name) => [name, []]));
  for (let round = -1; round < 20; round++) {
    for (const [name, run] of Object.entries(sides)) {
      for (let i = 0; i < 100; i++) {
        const started = performance.now();
        await run();
        if (round >= 0) times[name].push(performance.now() - started);
      }
    }
  }
  for (const [name, all] of Object.entries(times)) {
    all.sort((a, b) => a - b);
    const at = (q) => all[Math.floor(all.length * q)].toFixed(3);
    console.log(`${label}  ${name.padEnd(17)} p50 ${at(0.5)} ms  p99 ${at(0.99)} ms`);
  }
  agent.destroy();
}

await measure("stub (keep-alive)", stub.url, "not-a-real-token");
await measure("real service     ", servers.url, servers.token);
stub.close();
await servers.stop();
process.exit(0);
