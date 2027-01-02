# Marshal client for Java

Asks a [Marshal](../../README.md) decision service whether an agent's tool may
run, and obeys the answer. Java 17 or later, no runtime dependencies.

## Install

Nothing is published to Maven Central. Build it from this repository:

```bash
cd clients/java
mvn install -DskipTests
```

```xml
<dependency>
  <groupId>io.github.aryan-madaan</groupId>
  <artifactId>marshal-client</artifactId>
  <version>0.1.0</version>
</dependency>
```

## Use

Start the service (see "Agents that aren't written in Python" in
[the framework guide](../../docs/guides/frameworks.md)), then:

```java
var marshal = MarshalClient.builder("http://127.0.0.1:8787", System.getenv("MARSHAL_TOKEN")).build();
var call = ToolCall.of("support/session-1", "issue_refund", Map.of("order", "42"));
try {
    Object result = marshal.guard(call, () -> refunds.issue("42")); // runs only on "allow"
} catch (PendingApprovalException e) {
    System.out.println("Ask a person to approve " + e.approvalId() + ", then call again");
} catch (MarshalException e) {
    System.out.println(e.getMessage()); // refused, or Marshal unavailable
}
```

`guard` asks, runs your function, reports the outcome, has the result checked
and returns the checked result. Your function must return JSON values (`Map`,
`List`, `String`, `Number`, `Boolean` or `null`). Numbers may come back as a
different type (`Long`, `BigInteger` or `BigDecimal`), so read them as `Number`.

`authorize`, `checkResult`, `reportTool`, `resolveModel`, `reportUsage` and
`reportModel` are there if you need the steps separately. Create one client and
share it between threads.

## When Marshal is down

Nothing runs. `guard` throws `UnavailableException`, and there is no setting to
carry on without Marshal. A request times out after 5 seconds in total
(`.timeout(...)` to change it). The client does not retry.

If Marshal fails after your tool has run, the result is withheld and
`toolRan()` is `true`. Don't retry that call, or the tool runs twice. If only
the outcome report fails, you still get the result; use `.onReportFailure(...)`
to hear about it.

Interrupting the thread cancels the request and throws `CancellationException`.
If the interrupt arrives while your tool is running, the outcome is still
reported, which can take up to the timeout.

## Limits

- The token is sent only to the address you give. Redirects are not followed
  and system proxy settings are ignored; use `.proxy(...)` if you need one.
- Plain `http://` works only to `localhost`, `127.x.x.x` and `::1`, unless you
  call `.allowPlainHttp()`.
- Replies over 1 MiB are refused. The service refuses requests over 256 KiB, so
  a larger tool result is withheld after the tool has run.
- `java.util.logging` never receives the token. The JVM option
  `-Djdk.httpclient.HttpClient.log` with `headers` or `all` would print it, so
  the client refuses to start with either set. A transport of your own must not
  log headers.
- `-Djdk.httpclient.enableAllMethodRetry=true` would let the JDK resend
  requests. Don't set it.
- A `BigDecimal` the service would round is refused; send it as a string.
- The server closes idle connections after 2 seconds, and the JDK's client keeps
  them longer. If your agent reports outcomes at long intervals, start the JVM
  with `-Djdk.httpclient.keepalive.timeout=1`, so that a report is never sent on
  a connection that is just closing.
- Requests use HTTP/1.1. There is no asynchronous API.

## Test

```bash
MARSHAL_PYTHON=/path/to/python-with-marshal-ai mvn test
```

The tests start `../conformance/server.py`. To measure what the client adds to
a request, run `mvn test-compile` and then, with `MARSHAL_PYTHON` set,
`java -cp target/classes:target/test-classes io.github.aryanmadaan.marshal.Overhead`.

Apache-2.0 licensed: see [LICENSE](LICENSE).
