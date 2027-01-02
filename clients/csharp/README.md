# Marshal client for .NET

Asks a [Marshal](../../README.md) decision service whether an agent's tool may
run, and obeys the answer. The library targets .NET 8, uses only `HttpClient`
and `System.Text.Json`, and works with trimming and native AOT.

.NET 8 and 9 stopped receiving fixes in November 2026. Run it on .NET 10.

## Install

Nothing is published to NuGet. Reference the project from a copy of this
repository:

```bash
dotnet add reference path/to/marshal/clients/csharp/src/MarshalAI.Client
```

## Use

Start the service (see "Agents that aren't written in Python" in
[the framework guide](../../docs/guides/frameworks.md)), then:

```csharp
using var marshal = new MarshalClient("http://127.0.0.1:8787", Environment.GetEnvironmentVariable("MARSHAL_TOKEN")!);
var call = new ToolCall("support/session-1", "issue_refund", new JsonObject { ["order"] = "42" });
try
{
    var result = await marshal.GuardAsync(call, ct => refunds.IssueAsync("42", ct), cancellationToken); // runs only on "allow"
}
catch (PendingApprovalException e) { Console.WriteLine($"Ask a person to approve {e.ApprovalId}, then call again"); }
catch (MarshalException e) { Console.WriteLine(e.Message); } // refused, or Marshal unavailable
```

Here `IssueAsync` returns a `Task<JsonNode?>`. For your own types, pass source
generated type information, which keeps trimming and AOT working:
`GuardAsync(call, refunds.IssueReceiptAsync, MyJson.Default.Receipt)`.

`GuardAsync` asks, runs your function, reports the outcome, has the result
checked and returns the checked result. `AuthorizeAsync`, `CheckResultAsync`,
`ReportToolAsync`, `ResolveModelAsync`, `ReportUsageAsync` and
`ReportModelAsync` are there if you need the steps separately. Create one
client, share it, and dispose it when you are done.

## When Marshal is down

Nothing runs. `GuardAsync` throws `UnavailableException`, and there is no
setting to carry on without Marshal. A request times out after 5 seconds in
total (`MarshalClientOptions.Timeout`). The client does not retry.

If Marshal fails after your tool has run, the result is withheld and `ToolRan`
is `true`. Don't retry that call, or the tool runs twice. If only the outcome
report fails, you still get the result; set `OnReportFailure` to hear about it.

Cancelling your token cancels the request and throws
`OperationCanceledException`. If you cancel while the tool is running, what it
did is still reported (bounded by the timeout). If it then returns a result
anyway, the result is withheld.

## Limits

- The token is sent only to the address you give. Redirects are not followed
  and system proxy settings are ignored; set `Proxy` if you need one.
- Plain `http://` works only to `localhost`, `127.x.x.x` and `::1`, unless you
  set `AllowPlainHttp`.
- .NET's internal network traces (`Private.InternalDiagnostics.System.Net.*` at
  verbose level, from an `EventListener` or `dotnet-trace`) print requests with
  the token in them. While one is on, the client sends nothing and throws
  `UnavailableException`. Code in your process that reads `HttpRequestMessage`
  objects, such as a `DiagnosticListener` subscriber, can still see the header.
- Replies over 1 MiB are refused. The service refuses requests over 256 KiB, so
  a larger tool result is withheld after the tool has run.
- Arguments are `JsonObject`. A `decimal` the service would round, `NaN`,
  `Infinity` and unpaired surrogates are refused with `ArgumentException`.
- There are no synchronous methods.

## Test

```bash
MARSHAL_PYTHON=/path/to/python-with-marshal-ai dotnet test tests/MarshalAI.Client.Tests
```

The tests start `../conformance/server.py` and run on .NET 8 and .NET 10, so
both runtimes must be installed (add `-f net10.0` to use one). To measure what
the client adds to a request, with `MARSHAL_PYTHON` set:
`dotnet run -c Release -f net10.0 --project bench/Overhead`.

Apache-2.0 licensed: see [LICENSE](LICENSE).
