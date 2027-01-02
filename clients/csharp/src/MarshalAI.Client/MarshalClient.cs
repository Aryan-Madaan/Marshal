using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;
using System.Text.RegularExpressions;

namespace MarshalAI;

/// <summary>
/// Asks a Marshal decision service (<c>marshal-ai serve</c>) and obeys it. It holds
/// no rules of its own. Thread safe; make one and share it.
/// </summary>
/// <remarks>
/// Every method throws <see cref="UnavailableException"/> when there is no usable
/// answer, and <see cref="OperationCanceledException"/> when the caller cancels.
/// </remarks>
public sealed partial class MarshalClient : IDisposable
{
    private readonly string _base;
    private readonly string _token;
    private readonly TimeSpan _timeout;
    private readonly ITransport _transport;
    private readonly HttpTransport? _owned;
    private readonly Action<UnavailableException>? _onReportFailure;

    /// <summary>Creates a client. Nothing is sent until a method is called.</summary>
    /// <param name="url">The service's address; plain http is accepted only on loopback.</param>
    /// <param name="token">The token from <c>marshal-ai serve-token</c>.</param>
    /// <param name="options">Timeout, proxy and so on.</param>
    /// <exception cref="ArgumentException">A setting is unsafe or unusable.</exception>
    public MarshalClient(string url, string token, MarshalClientOptions? options = null)
    {
        options ??= new MarshalClientOptions();
        _base = Endpoint.Check(url, options.AllowPlainHttp, options.Proxy is not null);
        if (token is null || !TokenPattern().IsMatch(token))
        {
            throw new ArgumentException("the token must be non-empty printable ASCII without spaces");
        }

        if (options.Timeout <= TimeSpan.Zero || options.Timeout.TotalMilliseconds > int.MaxValue)
        {
            throw new ArgumentException("the timeout must be positive");
        }

        if (options.Transport is not null && options.Proxy is not null)
        {
            throw new ArgumentException("a proxy has no effect on your own transport: set one of them");
        }

        _token = token;
        _timeout = options.Timeout;
        _transport = options.Transport ?? (_owned = new HttpTransport(options.Proxy));
        _onReportFailure = options.OnReportFailure;
    }

    /// <summary>Asks whether a tool call may go ahead. Check <see cref="Decision.Allowed"/>.</summary>
    public Task<Decision> AuthorizeAsync(ToolCall call, CancellationToken cancellationToken = default) =>
        AuthorizeAsync(Encode(call), cancellationToken);

    /// <summary>
    /// Sends what a tool returned to be checked. Give the agent only the value this
    /// returns: secrets and hidden instructions are blanked out of it.
    /// </summary>
    /// <exception cref="RefusedException">The result must not be used.</exception>
    public Task<JsonNode?> CheckResultAsync(
        ToolCall call, JsonNode? result, CancellationToken cancellationToken = default) =>
        CheckResultAsync(Encode(call), Json.Write(result), cancellationToken);

    /// <summary>Records how a tool call went.</summary>
    /// <param name="call">The call that was made.</param>
    /// <param name="success">Whether it worked.</param>
    /// <param name="latencyMs">How long it took.</param>
    /// <param name="errorType">The error's type name, never its message.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public Task ReportToolAsync(
        ToolCall call, bool success, double? latencyMs = null, string? errorType = null,
        CancellationToken cancellationToken = default) =>
        ReportToolAsync(Encode(call), success, latencyMs, errorType, cancellationToken);

    /// <summary>Asks which model to use. Check <see cref="ModelDecision.Allowed"/>.</summary>
    public async Task<ModelDecision> ResolveModelAsync(
        ModelRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var context = request.Context is null ? null : Json.Write(request.Context);
        using var reply = await PostAsync("/v1/models/resolve", writer =>
        {
            writer.WriteString("principal", Json.Checked(request.Principal));
            writer.WriteString("logical_name", Json.Checked(request.LogicalName));
            WriteCommon(writer, request.OnBehalfOf, context, request.RunId);
        }, cancellationToken).ConfigureAwait(false);
        var root = reply.RootElement;
        var decision = Text(root, "decision");
        var reason = Reason(root);
        if (decision == "deny")
        {
            return new ModelDecision(Outcome.Deny, null, [], reason);
        }

        var model = Text(root, "model");
        if (decision != "allow" || string.IsNullOrEmpty(model))
        {
            throw Unclear();
        }

        var fallbacks = new List<string>();
        if (root.TryGetProperty("fallbacks", out var listed))
        {
            if (listed.ValueKind != JsonValueKind.Array)
            {
                throw Unclear();
            }

            foreach (var item in listed.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String || item.GetString() is not { Length: > 0 } name)
                {
                    throw Unclear();
                }

                fallbacks.Add(name);
            }
        }

        return new ModelDecision(Outcome.Allow, model, fallbacks.AsReadOnly(), reason);
    }

    /// <summary>Records the tokens a model call used, so budgets are charged.</summary>
    public Task ReportUsageAsync(
        ModelCaller caller, long promptTokens, long completionTokens,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return SendReportAsync("/v1/models/usage", writer =>
        {
            Write(writer, caller);
            writer.WriteNumber("prompt_tokens", promptTokens);
            writer.WriteNumber("completion_tokens", completionTokens);
        }, cancellationToken);
    }

    /// <summary>Records how a model call went.</summary>
    /// <param name="caller">Who called which model.</param>
    /// <param name="success">Whether it worked.</param>
    /// <param name="latencyMs">How long it took.</param>
    /// <param name="errorType">The error's type name, never its message.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    public Task ReportModelAsync(
        ModelCaller caller, bool success, double? latencyMs = null, string? errorType = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return SendReportAsync("/v1/models/outcome", writer =>
        {
            Write(writer, caller);
            WriteOutcome(writer, success, latencyMs, errorType);
        }, cancellationToken);
    }

    /// <summary>
    /// Runs a tool under Marshal: asks first, runs it only on "allow", reports the
    /// outcome, has the result checked and returns the checked result. The function
    /// runs at most once. Its own exceptions reach you unchanged.
    /// </summary>
    /// <exception cref="RefusedException">Refused.</exception>
    /// <exception cref="PendingApprovalException">A person has to approve first.</exception>
    /// <exception cref="UnavailableException">Marshal gave no usable answer.</exception>
    public Task<JsonNode?> GuardAsync(
        ToolCall call, Func<CancellationToken, Task<JsonNode?>> function,
        CancellationToken cancellationToken = default) =>
        GuardAsync(call, function, Json.Write, node => node, cancellationToken);

    /// <summary>
    /// <see cref="GuardAsync(ToolCall, Func{CancellationToken, Task{JsonNode}}, CancellationToken)"/>
    /// for a typed result. The checked result is read back as <typeparamref name="T"/>; if a
    /// blanked value no longer fits the type, that is an <see cref="UnavailableException"/>.
    /// </summary>
    public Task<T?> GuardAsync<T>(
        ToolCall call, Func<CancellationToken, Task<T>> function, JsonTypeInfo<T> type,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(type);
        return GuardAsync(
            call, function,
            value => Json.Write(JsonSerializer.SerializeToNode(value, type)),
            node => node is null ? default : node.Deserialize(type),
            cancellationToken);
    }

    /// <summary>Closes the connections, unless you supplied the transport.</summary>
    public void Dispose() => _owned?.Dispose();

    /// <summary>Names the address only.</summary>
    public override string ToString() => $"MarshalClient[{_base}]";

    private async Task<TOut> GuardAsync<TIn, TOut>(
        ToolCall call, Func<CancellationToken, Task<TIn>> function,
        Func<TIn, byte[]> encode, Func<JsonNode?, TOut> decode, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(function);
        // Written once, so later changes to the objects don't change what is reported.
        var encoded = Encode(call);
        var decision = await AuthorizeAsync(encoded, cancellationToken).ConfigureAwait(false);
        if (decision.Outcome == Outcome.Pending)
        {
            throw new PendingApprovalException(decision.ApprovalId!, decision.Reason);
        }

        if (!decision.Allowed)
        {
            throw new RefusedException(decision.Reason);
        }

        // Cancelled while asking: don't start the tool.
        cancellationToken.ThrowIfCancellationRequested();
        var clock = Stopwatch.StartNew();
        TIn result;
        try
        {
            result = await function(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception failure)
        {
            await ReportSafelyAsync(encoded, clock, failure).ConfigureAwait(false);
            throw;
        }

        await ReportSafelyAsync(encoded, clock, null).ConfigureAwait(false);
        try
        {
            var bytes = encode(result);
            return decode(await CheckResultAsync(encoded, bytes, cancellationToken).ConfigureAwait(false));
        }
        catch (RefusedException e)
        {
            throw new RefusedException(e.Reason, toolRan: true);
        }
        catch (UnavailableException e)
        {
            throw new UnavailableException(e.Message, e.InnerException, toolRan: true);
        }
        catch (Exception e)
        {
            // Cancelled, or a result that can't be written to JSON or read back.
            throw new UnavailableException(
                e is OperationCanceledException
                    ? "cancelled before the result was checked"
                    : "the result could not be checked: " + e.GetType().Name,
                e, toolRan: true);
        }
    }

    /// <summary>
    /// Reports after the tool ran. Not tied to the caller's token: what ran has to be
    /// recorded, and the timeout still bounds it. Never throws.
    /// </summary>
    private async Task ReportSafelyAsync(Encoded call, Stopwatch clock, Exception? failure)
    {
        try
        {
            await ReportToolAsync(
                call, failure is null, clock.Elapsed.TotalMilliseconds, TypeName(failure), CancellationToken.None)
                .ConfigureAwait(false);
        }
        catch (Exception e)
        {
            try
            {
                _onReportFailure?.Invoke(
                    e as UnavailableException ?? new UnavailableException("the outcome was not reported", e));
            }
            catch (Exception)
            {
                // The callback must not hide the result of a tool that already ran.
            }
        }
    }

    private static string? TypeName(Exception? failure)
    {
        if (failure is null)
        {
            return null;
        }

        var name = failure.GetType().Name;
        return TypeNamePattern().IsMatch(name) ? name : "Exception";
    }

    private async Task<Decision> AuthorizeAsync(Encoded call, CancellationToken cancellationToken)
    {
        using var reply = await PostAsync("/v1/tools/authorize", call.Write, cancellationToken).ConfigureAwait(false);
        var root = reply.RootElement;
        var reason = Reason(root);
        switch (Text(root, "decision"))
        {
            case "allow":
                return new Decision(Outcome.Allow, reason, null);
            case "deny":
                return new Decision(Outcome.Deny, reason, null);
            case "pending" when Text(root, "approval_id") is { Length: > 0 } id:
                return new Decision(Outcome.Pending, reason, Scrub(id));
            default:
                throw Unclear();
        }
    }

    private async Task<JsonNode?> CheckResultAsync(Encoded call, byte[] result, CancellationToken cancellationToken)
    {
        using var reply = await PostAsync("/v1/tools/result", writer =>
        {
            call.Write(writer);
            writer.WritePropertyName("result");
            writer.WriteRawValue(result, skipInputValidation: true);
        }, cancellationToken).ConfigureAwait(false);
        var root = reply.RootElement;
        var decision = Text(root, "decision");
        if (decision == "deny")
        {
            throw new RefusedException(Reason(root));
        }

        if (decision != "allow" || !root.TryGetProperty("result", out var checkedResult))
        {
            throw Unclear();
        }

        return checkedResult.ValueKind == JsonValueKind.Null ? null : JsonNode.Parse(checkedResult.GetRawText());
    }

    private Task ReportToolAsync(
        Encoded call, bool success, double? latencyMs, string? errorType, CancellationToken cancellationToken) =>
        SendReportAsync("/v1/tools/outcome", writer =>
        {
            call.Write(writer);
            WriteOutcome(writer, success, latencyMs, errorType);
        }, cancellationToken);

    private async Task SendReportAsync(string path, Action<Utf8JsonWriter> fields, CancellationToken cancellationToken)
    {
        using var reply = await PostAsync(path, fields, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The one place a request is sent: anything but 200 with a JSON object is "no".</summary>
    private async Task<JsonDocument> PostAsync(
        string path, Action<Utf8JsonWriter> fields, CancellationToken cancellationToken)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            fields(writer);
            writer.WriteEndObject();
        }

        cancellationToken.ThrowIfCancellationRequested();
        var headers = new Dictionary<string, string>
        {
            ["Authorization"] = "Bearer " + _token,
            ["Content-Type"] = "application/json",
        };
        TransportReply reply;
        using (var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            limit.CancelAfter(_timeout);
            try
            {
                // WaitAsync holds the timeout even against a transport that ignores the token.
                reply = await _transport.PostAsync(new Uri(_base + path), headers, stream.ToArray(), limit.Token)
                    .WaitAsync(limit.Token).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                cancellationToken.ThrowIfCancellationRequested();
                throw new UnavailableException(
                    "Marshal is unavailable: " + (e is OperationCanceledException ? "timed out" : e.GetType().Name), e);
            }
        }

        if (reply?.Body is null)
        {
            throw new UnavailableException("Marshal is unavailable: the transport gave no reply");
        }

        if (reply.Status != 200)
        {
            throw new UnavailableException("Marshal is unavailable: HTTP " + reply.Status);
        }

        try
        {
            return Json.ParseObject(reply.Body);
        }
        catch (JsonException)
        {
            // Not chained: the parser's message can quote the reply.
            throw new UnavailableException("Marshal is unavailable: the reply is not an acceptable JSON object");
        }
    }

    private static Encoded Encode(ToolCall call)
    {
        ArgumentNullException.ThrowIfNull(call);
        ArgumentNullException.ThrowIfNull(call.Arguments);
        return new Encoded(
            call.Principal, call.Tool, Json.Write(call.Arguments), call.OnBehalfOf?.ToArray(),
            call.Context is null ? null : Json.Write(call.Context), call.RunId);
    }

    private static void WriteCommon(
        Utf8JsonWriter writer, IReadOnlyList<string>? onBehalfOf, byte[]? context, string? runId)
    {
        if (onBehalfOf is not null)
        {
            writer.WriteStartArray("on_behalf_of");
            foreach (var id in onBehalfOf)
            {
                writer.WriteStringValue(Json.Checked(id));
            }

            writer.WriteEndArray();
        }

        if (context is not null)
        {
            writer.WritePropertyName("context");
            writer.WriteRawValue(context, skipInputValidation: true);
        }

        if (runId is not null)
        {
            writer.WriteString("run_id", Json.Checked(runId));
        }
    }

    private static void Write(Utf8JsonWriter writer, ModelCaller caller)
    {
        writer.WriteString("principal", Json.Checked(caller.Principal));
        writer.WriteString("model", Json.Checked(caller.Model));
        WriteCommon(writer, caller.OnBehalfOf, null, caller.RunId);
    }

    private static void WriteOutcome(Utf8JsonWriter writer, bool success, double? latencyMs, string? errorType)
    {
        writer.WriteBoolean("success", success);
        if (latencyMs is double latency)
        {
            writer.WriteNumber("latency_ms", latency);
        }

        if (errorType is not null)
        {
            writer.WriteString("error", Json.Checked(errorType));
        }
    }

    private static string? Text(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    // Server text ends up in exceptions, so a token echoed back is blanked.
    private string Scrub(string text) => text.Replace(_token, "[token]", StringComparison.Ordinal);

    private string Reason(JsonElement root) => Scrub(Text(root, "reason") ?? "");

    private static UnavailableException Unclear() => new("Marshal is unavailable: the reply is not a clear decision");

    [GeneratedRegex(@"\A[\x21-\x7e]+\z")]
    private static partial Regex TokenPattern();

    [GeneratedRegex(@"\A[A-Za-z0-9_.:-]{1,128}\z")]
    private static partial Regex TypeNamePattern();

    /// <summary>A tool call with its JSON already written.</summary>
    private sealed record Encoded(
        string Principal, string Tool, byte[] Arguments, string[]? OnBehalfOf, byte[]? Context, string? RunId)
    {
        public void Write(Utf8JsonWriter writer)
        {
            writer.WriteString("principal", Json.Checked(Principal));
            writer.WriteString("tool", Json.Checked(Tool));
            writer.WritePropertyName("arguments");
            writer.WriteRawValue(Arguments, skipInputValidation: true);
            WriteCommon(writer, OnBehalfOf, Context, RunId);
        }
    }
}
