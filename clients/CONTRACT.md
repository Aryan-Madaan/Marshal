# What every Marshal client must do

Marshal has one engine. A client, in any language, asks `marshal-ai serve`
for decisions and obeys them. It holds no rules of its own, so the rules
can't drift apart between languages. Every client must pass
[`conformance/cases.json`](conformance/cases.json).

## Calls

| Method | Request | Answer used |
|---|---|---|
| `authorize` | `POST /v1/tools/authorize` `{principal, tool, arguments}` | `decision`: `allow`, `deny`, `pending`; `reason`; `approval_id` |
| `checkResult` | `POST /v1/tools/result` `{principal, tool, arguments, result}` | `decision`; `result` |
| `reportTool` | `POST /v1/tools/outcome` `{principal, tool, arguments, success, latency_ms, error}` | none |
| `resolveModel` | `POST /v1/models/resolve` `{principal, logical_name}` | `decision`; `model`; `fallbacks`; `reason` |
| `reportUsage` | `POST /v1/models/usage` `{principal, model, prompt_tokens, completion_tokens}` | none |
| `reportModel` | `POST /v1/models/outcome` `{principal, model, success, latency_ms, error}` | none |

Every call takes `run_id` and `on_behalf_of` (list). All but `reportUsage` and
`reportModel` also take `context` (object). Send a field only when the caller
set it.
`error` is the error's type name, never its message.

`guard` ties the tool calls together, and is what most people should use:
authorize, run the function only on `allow`, report the outcome, check the
result, return the checked result. Names follow each language's habits.

## Rules

1. **Only HTTP 200 with a JSON object whose `decision` is the exact string
   `"allow"`, under the exact key `"decision"`, means go.** Any other status, a
   redirect, a timeout, a refused connection, a wrong content, a missing field
   or `"Allow"` means no. For
   `resolveModel`, `model` must also be a non-empty string. For
   `checkResult`, `result` must be present.
2. **The function never runs before `allow`,** and never runs twice. No
   automatic retry after a request may have reached the server, except that
   a connection reused from a pool and found closed before any reply may be
   retried once for `authorize`, `checkResult` and `resolveModel`.
3. **Failures are typed:** refused, waiting for approval (with the id) and
   unavailable are three different errors or results. All of them stop the
   call. There is no option to continue when Marshal is unavailable.
4. **A failed report never hides or repeats a tool call** that already ran.
   Hand the failure to an optional callback. A failed result check withholds
   the result and says that the tool already ran.
5. **The token is never logged,** printed in errors or in a debug view. It
   is sent only to the configured address: don't follow redirects, and use
   a proxy only if the caller sets one. Plain `http://` only to loopback
   (`localhost`, `127.0.0.0/8`, `::1`), unless the caller opts in by name.
6. **Bounds:** a total timeout per request (default 5 s), and at most 1 MiB
   of reply. Cancelling the caller's context cancels the request.
   The service refuses a request over 256 KiB, so a larger tool result is
   withheld after the tool has run: have tools return less, or a reference.
7. **No dependencies** beyond the standard library where that is realistic.
8. **Speed:** reuse connections when the server allows it, and drop one that
   has been idle for a second: the server closes it after two, and a report
   sent at that moment would be lost. Never add a call
   the caller didn't need.

Numbers, text and nesting in `arguments` must arrive unchanged: approvals
are bound to the exact arguments.

## Testing

`python clients/conformance/server.py` starts two servers on free ports and
prints one line of JSON: `{"url", "token", "fault_url"}`. It stops when its
standard input closes. `url` is a real Marshal. `fault_url` plus a case's
`path` is a server that misbehaves in that way; use it as the base address.
