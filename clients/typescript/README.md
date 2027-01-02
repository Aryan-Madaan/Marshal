# Marshal client for TypeScript and JavaScript

Asks a running `marshal-ai serve` whether your agent may use a tool, and does
what it says. The rules live in the service; this package has none. Node 20 or
newer, ESM, no dependencies.

## Install

It isn't on npm yet. Build it from this repository:

```bash
cd clients/typescript && npm ci && npm pack     # writes marshal-ai-client-0.1.0.tgz
cd /your/app && npm install /path/to/marshal/clients/typescript/marshal-ai-client-0.1.0.tgz
```

## Use

```ts
import { Marshal, MarshalPending } from "marshal-ai-client";

const marshal = new Marshal({ url: "http://127.0.0.1:8787", token: process.env.MARSHAL_TOKEN! });
try {
  const hits = await marshal.guard(
    { principal: "support/session-1", tool: "search_kb", arguments: { q: "refunds" } },
    ({ q }) => searchKnowledgeBase(q), // runs only if Marshal says "allow"
  );
} catch (error) {
  if (!(error instanceof MarshalPending)) throw error;
  console.log(`ask someone to approve ${error.approvalId}, then make the same call again`);
}
```

A whole tool map, including Vercel AI SDK tools, takes one line. The key is the
tool's name:

```ts
const safeTools = marshal.wrapTools({ principal: "support/session-1" }, tools);
```

`authorize`, `checkResult`, `reportTool`, `resolveModel`, `reportUsage` and
`reportModel` are there too, for when `guard` doesn't fit.

## When Marshal is down

Nothing runs. There is no switch to change that. You get one of these, all
subclasses of `MarshalError`:

| Error | Meaning | Did the tool run? |
|---|---|---|
| `MarshalDenied` | refused | no |
| `MarshalPending` | a person has to approve (`approvalId`) | no |
| `MarshalUnavailable` | unreachable, timed out (5 s), cancelled, not HTTP 200, unreadable | no, from `guard` |
| `MarshalResultWithheld` | the result could not be cleared | **yes**: don't just retry |

If only the report after a tool call fails, you still get the result; pass
`onReportError` to hear about it.

## Limits

- Arguments and results must be plain JSON data. `NaN`, `Date`, `Map`, class
  instances and the like throw instead of being quietly changed.
- `guard` hands your function a copy of the arguments as approved, and hands
  you the checked copy of the result.
- The service takes requests up to 256 KiB, and replies are read up to 1 MiB.
  A larger result is withheld after the tool has run.
- Streaming results aren't supported.
- An error thrown by your tool reaches you unchanged. Its message is **not**
  checked, so don't pass it to the model without thought.
- `guard` makes three requests: authorize, report, check the result.
- The token goes only to `url`. Redirects are never followed and proxy
  settings are ignored; pass an `agent` if you need a proxy or your own CA.
  Plain `http://` works only to this machine unless you set `allowPlainHttp`.
- Bun and Deno have not been tested.

## Test

```bash
MARSHAL_PYTHON=../../.venv/bin/python npm test
```

Apache 2.0 licence: [LICENSE](LICENSE).
