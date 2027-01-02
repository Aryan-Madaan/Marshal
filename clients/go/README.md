# Marshal client for Go

Asks a running `marshal-ai serve` whether your agent may use a tool, and does
what it says. The rules live in the service; this package has none. Standard
library only, Go 1.26 or newer, safe for concurrent use.

## Install

No version is tagged yet. Point your module at a copy of this repository:

```bash
go mod edit -replace github.com/Aryan-Madaan/marshal/clients/go=/path/to/marshal/clients/go
go get github.com/Aryan-Madaan/marshal/clients/go
```

## Use

```go
import marshal "github.com/Aryan-Madaan/marshal/clients/go"

client, err := marshal.New("http://127.0.0.1:8787", os.Getenv("MARSHAL_TOKEN"), nil)
if err != nil { /* bad address or token */ }

call := marshal.ToolCall{Principal: "support/session-1", Tool: "search_kb"}
hits, err := marshal.Guard(ctx, client, call, Query{Q: "refunds"},
	func(ctx context.Context, q Query) ([]Hit, error) { return search(ctx, q.Q) }) // only on "allow"
var pending *marshal.PendingError
if errors.As(err, &pending) {
	log.Printf("ask someone to approve %s, then make the same call again", pending.ApprovalID)
}
```

`Authorize`, `CheckResult`, `ReportTool`, `ResolveModel`, `ReportUsage` and
`ReportModel` are there too, for when `Guard` doesn't fit.

## When Marshal is down

Nothing runs. There is no switch to change that. Check with `errors.Is`:

| Error | Meaning | Did the tool run? |
|---|---|---|
| `ErrDenied` | refused | no |
| `ErrPending` | a person has to approve (`*PendingError` has the id) | no |
| `ErrUnavailable` | unreachable, timed out (5 s), cancelled, not HTTP 200, unreadable | no, from `Guard` |
| `ErrResultWithheld` | the result could not be cleared | **yes**: don't just retry |

`ErrResultWithheld` never also matches `ErrUnavailable`, so code that retries
on "unavailable" can't run a tool twice. If only the report after a tool call
fails, you still get the result; set `Options.OnReportError` to hear about it.

## Limits

- Arguments must encode to a JSON object. Text that isn't valid UTF-8 is
  refused. (A custom `MarshalText` that returns bad bytes is not caught.)
- `Guard` hands your function a copy decoded from what was approved, and builds
  the result from the checked JSON. Fields JSON skips are empty. Numbers in
  `any` fields are `json.Number`.
- A `[]byte` travels as base64, so Marshal can't see inside it. Return text as
  a `string` if you want it checked.
- The service takes requests up to 256 KiB, and replies are read up to 1 MiB.
  A larger result is withheld after the tool has run.
- An error from your tool reaches you unchanged. Its message is **not**
  checked, so don't pass it to the model without thought.
- `Guard` makes three requests: authorize, report, check the result.
- The token goes only to the address given. Redirects are never followed and
  no proxy is read from the environment; set `Options.Proxy` or `Options.TLS`
  if you need them. Plain `http://` works only to this machine unless you set
  `Options.AllowPlainHTTP`.

## Test

```bash
MARSHAL_PYTHON=../../.venv/bin/python go test -race ./...
```

Apache 2.0 licence: [LICENSE](LICENSE).
