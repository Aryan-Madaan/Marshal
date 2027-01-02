// Behaviour the shared cases can't reach: cancellation, failed reports,
// connection reuse, and what exactly goes on the wire.
import assert from "node:assert/strict";
import { test } from "node:test";
import { inspect } from "node:util";
import {
  Marshal, MarshalDenied, MarshalPending, MarshalResultWithheld, MarshalUnavailable,
} from "../dist/index.js";
import { allow, fakeTransport, rawServer } from "./helpers.mjs";

const call = { principal: "test/a", tool: "search", arguments: { q: "x" } };
const TOKEN = "not-a-real-token";
const outcome = { success: true };
const using = (transport, more) => new Marshal({ transport, ...more });
const http = (url, more) => new Marshal({ url, token: TOKEN, ...more });

test("the function runs on allow and on nothing else", async () => {
  const replies = [
    {}, { decision: "deny" }, { decision: "Allow" }, { decision: "ALLOW" }, { decision: "allow " },
    { decision: ["allow"] }, { decision: true }, { decision: "pending" }, { decision: "pending", approval_id: 7 },
    { decision: "pending", approval_id: "a1" }, { Decision: "allow" }, null, "allow", [1],
  ];
  for (const reply of replies) {
    let runs = 0;
    await assert.rejects(using(fakeTransport(() => reply)).guard(call, () => runs++));
    assert.equal(runs, 0, JSON.stringify(reply));
  }
  for (const status of [201, 204, 301, 429, 503]) {
    const marshal = using({ post: async () => ({ status, body: '{"decision":"allow"}' }) });
    await assert.rejects(marshal.authorize(call), (e) => e instanceof MarshalUnavailable && e.status === status);
  }
});

test("refusals are typed", async () => {
  const denied = using(fakeTransport(() => ({ decision: "deny", reason: "no" })));
  await assert.rejects(denied.authorize(call), (e) => e instanceof MarshalDenied && e.reason === "no");
  const pending = using(fakeTransport(() => ({ decision: "pending", approval_id: "a1", reason: "ask" })));
  await assert.rejects(pending.authorize(call), (e) => e instanceof MarshalPending && e.approvalId === "a1");
});

test("a model needs a name, and a result needs to be there", async () => {
  for (const reply of [{}, { model: "" }, { model: 4 }, { model: "m", fallbacks: "n" }]) {
    const marshal = using(fakeTransport(() => ({ decision: "allow", ...reply })));
    await assert.rejects(marshal.resolveModel({ principal: "test/a", logicalName: "chat" }), MarshalUnavailable);
  }
  const marshal = using(fakeTransport(() => ({ decision: "allow" })));
  await assert.rejects(marshal.checkResult({ ...call, result: 1 }), MarshalUnavailable);
});

test("only what the caller set is sent, and guard makes three calls", async () => {
  const transport = fakeTransport(allow);
  await using(transport).guard(call, () => 1);
  assert.deepEqual(transport.paths(), ["authorize", "outcome", "result"]);
  const [authorize, report, result] = transport.sent.map((r) => r.body);
  assert.deepEqual(authorize, call);
  assert.deepEqual(Object.keys(report).sort(), ["arguments", "latency_ms", "principal", "success", "tool"]);
  assert.deepEqual(result, { ...call, result: 1 });
  assert.deepEqual(transport.sent.map((r) => r.options.retryStale), [true, false, true]);
});

test("optional fields arrive under the service's names", async () => {
  const transport = fakeTransport(allow);
  await using(transport).guard({ ...call, onBehalfOf: ["ann"], context: { c: "EU" }, runId: "r1" }, () => 1);
  for (const { body } of transport.sent) {
    assert.deepEqual([body.on_behalf_of, body.context, body.run_id], [["ann"], { c: "EU" }, "r1"]);
  }
});

test("the function gets what was approved, even if the caller's object changes", async () => {
  const args = { amount: 1, list: [1] };
  const transport = fakeTransport((path, request) => {
    args.amount = 1000;
    args.list.push(1000);
    return allow(path, request);
  });
  const seen = await using(transport).guard({ ...call, arguments: args }, (approved) => {
    const copy = structuredClone(approved);
    approved.amount = 5; // must not reach the report or the result check
    return copy;
  });
  assert.deepEqual(seen, { amount: 1, list: [1] });
  for (const { body } of transport.sent) assert.deepEqual(body.arguments, { amount: 1, list: [1] });
});

test("values JSON would change are refused before anything is sent", async () => {
  const cycle = {};
  cycle.self = cycle;
  class Thing { a = 1; }
  const bad = [
    { n: NaN }, { n: -Infinity }, { n: 1n }, { f: () => 1 }, { d: new Date(0) }, { m: new Map() },
    { s: new Set() }, { t: new Thing() }, { a: [undefined] }, { a: new Array(2) }, { j: { toJSON: () => 1 } },
    { y: Symbol("y") }, cycle,
  ];
  const transport = fakeTransport(allow);
  for (const args of bad) {
    await assert.rejects(using(transport).guard({ ...call, arguments: args }, () => assert.fail()), TypeError);
  }
  for (const args of [null, [], 1, "x", undefined]) {
    await assert.rejects(using(transport).authorize({ ...call, arguments: args }), TypeError);
  }
  assert.equal(transport.sent.length, 0);
  await using(transport).authorize({ ...call, arguments: { skip: undefined, n: Object.create(null), z: null } });
  assert.deepEqual(transport.sent[0].body.arguments, { n: {}, z: null });
});

test("a failed report neither hides nor repeats the call", async () => {
  const transport = fakeTransport((path, request) => {
    if (path.endsWith("outcome")) throw new Error("connection lost");
    return allow(path, request);
  });
  const reported = [];
  let runs = 0;
  const marshal = using(transport, { onReportError: (error, tool) => reported.push([error, tool]) });
  assert.equal(await marshal.guard(call, () => ++runs), 1);
  assert.equal(runs, 1);
  assert.equal(reported.length, 1);
  assert.ok(reported[0][0] instanceof MarshalUnavailable);
  assert.equal(reported[0][1], "search");
  assert.deepEqual(transport.paths(), ["authorize", "outcome", "result"]);

  // No callback, a callback that throws, and one that rejects.
  const callbacks = [undefined, () => { throw new Error("bug"); }, async () => { throw new Error("bug"); }];
  for (const onReportError of callbacks) {
    assert.equal(await using(transport, { onReportError }).guard(call, () => 2), 2);
    const own = new RangeError("the tool's own");
    await assert.rejects(using(transport, { onReportError }).guard(call, () => { throw own; }), (e) => e === own);
  }
});

test("a thrown error is reported by type, never by message", async () => {
  class SecretLeak extends Error {}
  class $Odd extends Error {}
  for (const [thrown, name] of [[new SecretLeak("private words"), "SecretLeak"], [new $Odd(), "Error"], ["x", "string"]]) {
    const transport = fakeTransport(allow);
    await assert.rejects(using(transport).guard(call, () => { throw thrown; }), (e) => e === thrown);
    assert.deepEqual(transport.paths(), ["authorize", "outcome"]);
    assert.equal(transport.sent[1].body.error, name);
    assert.ok(!JSON.stringify(transport.sent[1].body).includes("private words"));
  }
});

test("a failed result check withholds the result and says the tool ran", async () => {
  const answers = [() => ({ decision: "deny", reason: "secret" }), () => ({}), () => ({ decision: "allow" }),
    () => { throw new Error("down"); }];
  for (const answer of answers) {
    const transport = fakeTransport((path, r) => (path.endsWith("result") ? answer() : allow(path, r)));
    let runs = 0;
    await assert.rejects(using(transport).guard(call, () => ++runs), (e) => {
      return e instanceof MarshalResultWithheld && /already ran/.test(e.message) &&
        !(e instanceof MarshalDenied) && !(e instanceof MarshalUnavailable);
    });
    assert.equal(runs, 1);
  }
  // A result that can't be sent as JSON is withheld too.
  await assert.rejects(using(fakeTransport(allow)).guard(call, () => new Date(0)), MarshalResultWithheld);
});

test("the checked result is returned, not the function's", async () => {
  const transport = fakeTransport((path, r) =>
    path.endsWith("result") ? { decision: "allow", result: "[redacted]" } : allow(path, r));
  assert.equal(await using(transport).guard(call, () => "raw"), "[redacted]");
  assert.equal(await using(fakeTransport(allow)).guard(call, () => undefined), undefined);
});

test("wrapTools guards plain functions and AI SDK tools", async () => {
  const transport = fakeTransport(allow);
  const signal = new AbortController().signal;
  const sdk = {
    description: "d",
    suffix: "!",
    async execute(input, options) {
      assert.equal(options.abortSignal, signal);
      return input.q + this.suffix;
    },
  };
  const tools = using(transport).wrapTools({ principal: "test/a" }, { plain: ({ q }) => q, sdk });
  assert.equal(await tools.plain({ q: "a" }), "a");
  assert.equal(await tools.sdk.execute({ q: "b" }, { abortSignal: signal }), "b!");
  assert.equal(tools.sdk.description, "d");
  assert.deepEqual(transport.sent.map((r) => r.body.tool), ["plain", "plain", "plain", "sdk", "sdk", "sdk"]);
  const denied = using(fakeTransport(() => ({ decision: "deny" })));
  const blocked = denied.wrapTools({ principal: "test/a" }, { plain: () => assert.fail() });
  await assert.rejects(blocked.plain({}), MarshalDenied);
  assert.throws(() => denied.wrapTools({ principal: "test/a" }, { remote: { description: "d" } }), TypeError);
});

test("cancellation stops the request, and the function doesn't start", async (t) => {
  const server = await rawServer(() => "ignore");
  t.after(server.close);
  const marshal = http(server.url);
  const stopped = (error) => error instanceof MarshalUnavailable && error.message.includes("cancelled");
  let runs = 0;

  await assert.rejects(marshal.guard({ ...call, signal: AbortSignal.abort() }, () => runs++), stopped);
  assert.equal(server.state.requests.length, 0);

  const controller = new AbortController();
  setTimeout(() => controller.abort(), 50);
  const started = performance.now();
  await assert.rejects(marshal.guard({ ...call, signal: controller.signal }, () => runs++), stopped);
  assert.ok(performance.now() - started < 2000);

  // Cancelled after "allow" arrived but before the function started.
  const late = new AbortController();
  const transport = fakeTransport((path, r) => (late.abort(), allow(path, r)));
  await assert.rejects(using(transport).guard({ ...call, signal: late.signal }, () => runs++), stopped);
  assert.equal(runs, 0);
});

test("cancelling while the tool runs still reports it, and withholds the result", async () => {
  const controller = new AbortController();
  const transport = fakeTransport((path, r) => {
    r.options.signal?.throwIfAborted();
    return allow(path, r);
  });
  await assert.rejects(
    using(transport).guard({ ...call, signal: controller.signal }, (_, signal) => {
      assert.equal(signal, controller.signal);
      controller.abort();
      return 1;
    }),
    MarshalResultWithheld,
  );
  assert.deepEqual(transport.paths(), ["authorize", "outcome", "result"]);
});

test("the timeout bounds the whole request", async (t) => {
  const server = await rawServer(() => "ignore");
  t.after(server.close);
  const started = performance.now();
  await assert.rejects(http(server.url, { timeoutMs: 100 }).authorize(call), /no reply within 100 ms/);
  assert.ok(performance.now() - started < 2000);
  assert.equal(server.state.requests.length, 1);
});

test("connections are reused", async (t) => {
  const server = await rawServer(() => "reply");
  t.after(server.close);
  const marshal = http(server.url);
  for (let i = 0; i < 5; i++) await marshal.authorize(call);
  assert.equal(server.state.sockets, 1);
});

for (const method of ["authorize", "checkResult", "resolveModel"]) {
  test(`${method} is retried once when a reused connection was closed`, async (t) => {
    const server = await rawServer((_, onSocket) => (onSocket === 1 ? "reply" : "close"));
    t.after(server.close);
    const marshal = http(server.url);
    const args = { ...call, result: 1, logicalName: "chat" };
    await marshal.authorize(call);
    await marshal[method](args);
    assert.equal(server.state.requests.length, 3);
  });
}

test("never a second retry, and none on a fresh connection", async (t) => {
  const server = await rawServer((n) => (n === 1 ? "reply" : "close"));
  t.after(server.close);
  const marshal = http(server.url);
  await marshal.authorize(call);
  await assert.rejects(marshal.authorize(call), MarshalUnavailable);
  assert.equal(server.state.requests.length, 3);
  await assert.rejects(marshal.authorize(call), MarshalUnavailable);
  assert.equal(server.state.requests.length, 4);
});

for (const [method, args] of [
  ["reportTool", { ...call, ...outcome }],
  ["reportModel", { principal: "test/a", model: "m", ...outcome }],
  ["reportUsage", { principal: "test/a", model: "m", promptTokens: 1, completionTokens: 1 }],
]) {
  test(`${method} is never retried`, async (t) => {
    const server = await rawServer((_, onSocket) => (onSocket === 1 ? "reply" : "close"));
    t.after(server.close);
    const marshal = http(server.url);
    await marshal.authorize(call);
    await assert.rejects(marshal[method](args), MarshalUnavailable);
    assert.equal(server.state.requests.length, 2);
  });
}

test("no server, no proxy from the environment, no token in sight", async () => {
  const marshal = http("http://127.0.0.1:1");
  await assert.rejects(marshal.authorize(call), (error) => {
    assert.ok(error instanceof MarshalUnavailable);
    for (const printed of [inspect(error, { depth: 20, showHidden: true }), inspect(marshal, { depth: 20, showHidden: true }), JSON.stringify(marshal)]) {
      assert.ok(!printed.includes(TOKEN), printed);
    }
    return true;
  });
});
