// Every case in ../../conformance/cases.json, against ../../conformance/server.py.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { inspect } from "node:util";
import { Marshal, MarshalDenied, MarshalError, MarshalPending, MarshalUnavailable } from "../dist/index.js";
import { cases, startServers } from "./helpers.mjs";

let servers;
before(async () => (servers = await startServers()));
after(() => servers?.stop());

const client = (url = servers.url, more = {}) => new Marshal({ url, token: servers.token, ...more });
const camel = {
  on_behalf_of: "onBehalfOf", run_id: "runId", logical_name: "logicalName",
  prompt_tokens: "promptTokens", completion_tokens: "completionTokens", latency_ms: "latencyMs",
};
const named = (args) => Object.fromEntries(Object.entries(args).map(([k, v]) => [camel[k] ?? k, v]));
const outcomes = new Map([[MarshalDenied, "deny"], [MarshalPending, "pending"], [MarshalUnavailable, "unavailable"]]);

async function run(marshal, call, args) {
  try {
    const value = await marshal[call](named(args));
    return { outcome: call.startsWith("report") ? "recorded" : "allow", value };
  } catch (error) {
    if (!(error instanceof MarshalError)) throw error;
    return { outcome: outcomes.get(error.constructor), error };
  }
}

test("calls", async (t) => {
  const marshal = client();
  for (const c of cases.calls) {
    await t.test(c.name, async () => {
      const got = await run(marshal, c.call, c.args);
      assert.equal(got.outcome, c.expect.outcome, got.error?.message);
      if (c.expect.has === "approval_id") assert.ok(got.error.approvalId);
      if (c.repeat) {
        const again = await run(marshal, c.call, { ...c.args, ...c.repeat });
        assert.equal(again.outcome, c.expect.outcome);
        assert.equal(again.error.approvalId, got.error.approvalId);
      }
      if ("result" in c.expect) assert.deepEqual(got.value, c.expect.result);
      if ("model" in c.expect) assert.equal(got.value.model, c.expect.model);
      if ("fallbacks" in c.expect) assert.deepEqual(got.value.fallbacks, c.expect.fallbacks);
    });
  }
});

test("guard", async (t) => {
  const errors = { refused: MarshalDenied, pending: MarshalPending, unavailable: MarshalUnavailable };
  for (const c of cases.guard) {
    await t.test(c.name, async () => {
      let runs = 0;
      const own = new Error("the tool broke");
      const marshal = client(c.base ?? servers.url, { onReportError: (e) => assert.fail(e) });
      const done = marshal.guard(named(c.args), () => {
        runs++;
        if (c.function_fails) throw own;
        return c.function_returns;
      });
      if ("returns" in c.expect) assert.deepEqual(await done, c.expect.returns);
      else await assert.rejects(done, (e) => (c.function_fails ? e === own : e instanceof errors[c.expect.error]));
      assert.equal(runs, c.expect.runs);
    });
  }
});

const CALLS = {
  authorize: { principal: "test/a", tool: "search", arguments: {} },
  checkResult: { principal: "test/a", tool: "search", arguments: {}, result: 1 },
  resolveModel: { principal: "test/a", logicalName: "chat" },
};

/** Nothing printable about an error or a client may contain the token. */
function assertNoToken(value) {
  const seen = [inspect(value, { depth: 20, showHidden: true }), String(value), JSON.stringify(value)];
  for (let e = value; e instanceof Error; e = e.cause) seen.push(e.message, e.stack);
  for (const printed of seen) assert.ok(!printed?.includes(servers.token), printed);
}

test("faults: every one of them means no", { concurrency: true }, async (t) => {
  await Promise.all(
    cases.faults.paths.map((path) =>
      t.test(path, async () => {
        const marshal = client(servers.fault_url + path, { timeoutMs: 2000 });
        assertNoToken(marshal);
        for (const [call, args] of Object.entries(CALLS)) {
          await assert.rejects(marshal[call](args), (error) => {
            assertNoToken(error);
            return error instanceof MarshalUnavailable;
          });
        }
        let runs = 0;
        await assert.rejects(marshal.guard(CALLS.authorize, () => runs++), MarshalUnavailable);
        assert.equal(runs, 0);
      }),
    ),
  );
  const followed = await (await fetch(`${servers.fault_url}/redirected`)).json();
  assert.equal(followed, 0);
});

test("construction", async (t) => {
  const { refused, accepted } = cases.construction;
  const token = "not-a-real-token";
  for (const url of refused) {
    await t.test(`refuses ${url || "(empty)"}`, () => {
      assert.throws(() => new Marshal({ url, token }), (e) => e instanceof TypeError && !e.message.includes("user:pass"));
    });
  }
  for (const url of refused.slice(0, 2)) {
    await t.test(`accepts ${url} when asked to`, () => new Marshal({ url, token, allowPlainHttp: true }));
  }
  for (const url of refused.slice(2)) {
    await t.test(`still refuses ${url || "(empty)"}`, () => {
      assert.throws(() => new Marshal({ url, token, allowPlainHttp: true }), TypeError);
    });
  }
  for (const url of accepted) await t.test(`accepts ${url}`, () => new Marshal({ url, token }));
  await t.test("refuses a bad token without quoting it, and a bad timeout", () => {
    for (const bad of ["", "two words", "line\nbreak", undefined]) {
      assert.throws(
        () => new Marshal({ url: accepted[0], token: bad }),
        (e) => e instanceof TypeError && (!bad || !e.message.includes(bad)),
      );
    }
    for (const timeoutMs of [0, -1, Infinity, NaN]) {
      assert.throws(() => new Marshal({ url: accepted[0], token, timeoutMs }), TypeError);
    }
  });
});

test("many guards at once against the real service", async () => {
  const marshal = client(servers.url, { onReportError: (e) => assert.fail(e) });
  const results = await Promise.all(
    Array.from({ length: 200 }, (_, i) =>
      marshal.guard({ principal: `test/c${i}`, tool: "search", arguments: { i } }, ({ i }) => i),
    ),
  );
  assert.deepEqual(results, Array.from({ length: 200 }, (_, i) => i));
});
