# Marshal client for Rust

Asks [Marshal](../../README.md) before your agent's tools run. It holds no rules: `marshal-ai serve` decides
([contract](../CONTRACT.md)), and anything but an explicit "allow" stops the call.

Not on crates.io yet. Use it from a checkout of the repository (Rust 1.85+, and a C compiler for the TLS library):

```toml
[dependencies]
marshal-client = { path = "Marshal/clients/rust" }
serde_json = "1"
```

```rust,ignore
use marshal_client::{Client, Options, ToolCall};

let client = Client::new(Options::new("http://127.0.0.1:8787", std::env::var("MARSHAL_TOKEN")?))?;
let arguments = serde_json::json!({"order": "42", "amount": 30});
let call = ToolCall::new("support/session-1", "issue_refund", &arguments);

let receipt: String = client.guard(&call, |arguments| issue_refund(arguments))?;
// Use `receipt`: it is the result as Marshal let it through.
```

## When Marshal says no, or is down

`guard` returns a `GuardError` and you can tell what happened:

| error | did the tool run? |
|---|---|
| `NotRun(Error::Refused { reason })` | no |
| `NotRun(Error::Pending { approval_id, .. })` | no: approve it, then make the same call again |
| `NotRun(Error::Unavailable { .. })` | no |
| `Tool(your error)` | yes, and it failed |
| `ResultWithheld(..)` | **yes**: don't run it again |

If Marshal is down, slow (over 5 seconds), or answers anything unexpected, tools don't run. There is no switch to
carry on without it. If only the report of a finished call fails, you still get the result; set
`Options::on_report_error` to hear about it.

## Limits

- The calls block. In async code, use your runtime's blocking pool (`spawn_blocking`). A call in progress can't be
  cancelled; the timeout bounds it.
- One request may take `Options::timeout` in total. A reply over 1 MiB is refused. The service itself refuses a
  request over 256 KiB.
- No proxy unless you set `Options::proxy`; the environment is ignored. For a private CA, set `Options::ca_pem`.
- A request is never sent twice, so a kept connection that a proxy closed at the wrong moment shows up as
  `Unavailable`.
- Turning on `trace` logging for `ureq_proto` logs request bodies, which include tool arguments. The token is not
  logged. Use only this crate's HTTP client for that promise: your own `Transport` has to keep it itself.
- The token is held in memory until the client is dropped and is not wiped.

## Test

```bash
MARSHAL_PYTHON=/path/to/python-with-marshal cargo test --locked
cargo test --release --test overhead -- --ignored --nocapture
```

Apache 2.0 licensed, see [LICENSE](LICENSE).
