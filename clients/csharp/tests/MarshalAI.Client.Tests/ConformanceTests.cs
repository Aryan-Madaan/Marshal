using System.Text.Json.Nodes;
using Xunit;

namespace MarshalAI.Tests;

/// <summary>Every entry of clients/conformance/cases.json.</summary>
public class ConformanceTests
{
    private static MarshalClient Client(string url) =>
        new(url, Servers.Token, new MarshalClientOptions { Timeout = TimeSpan.FromSeconds(2) });

    private static ToolCall Call(JsonNode args) =>
        new((string)args["principal"]!, (string)args["tool"]!, args["arguments"]!.DeepClone().AsObject())
        {
            OnBehalfOf = args["on_behalf_of"]?.AsArray().Select(id => (string)id!).ToArray(),
            Context = args["context"]?.DeepClone().AsObject(),
            RunId = (string?)args["run_id"],
        };

    private static ModelCaller Caller(JsonNode args) => new((string)args["principal"]!, (string)args["model"]!);

    /// <summary>What one call came to, in the words cases.json uses.</summary>
    private static async Task<JsonObject> Run(MarshalClient client, string method, JsonNode args)
    {
        var got = new JsonObject();
        try
        {
            switch (method)
            {
                case "authorize":
                    var decision = await client.AuthorizeAsync(Call(args));
                    got["outcome"] = decision.Outcome.ToString().ToLowerInvariant();
                    if (decision.ApprovalId is not null)
                    {
                        got["approval_id"] = decision.ApprovalId;
                    }

                    break;
                case "checkResult":
                    got["result"] = await client.CheckResultAsync(Call(args), args["result"]?.DeepClone());
                    got["outcome"] = "allow";
                    break;
                case "resolveModel":
                    var model = await client.ResolveModelAsync(
                        new ModelRequest((string)args["principal"]!, (string)args["logical_name"]!));
                    got["outcome"] = model.Outcome.ToString().ToLowerInvariant();
                    if (model.Allowed)
                    {
                        got["model"] = model.Model;
                        got["fallbacks"] = new JsonArray(model.Fallbacks.Select(f => (JsonNode?)f).ToArray());
                    }

                    break;
                case "reportUsage":
                    await client.ReportUsageAsync(
                        Caller(args), (long)args["prompt_tokens"]!, (long)args["completion_tokens"]!);
                    got["outcome"] = "recorded";
                    break;
                case "reportModel":
                    await client.ReportModelAsync(
                        Caller(args), (bool)args["success"]!, (double)args["latency_ms"]!, (string?)args["error"]);
                    got["outcome"] = "recorded";
                    break;
                default:
                    Assert.Fail("unknown call " + method);
                    break;
            }
        }
        catch (RefusedException)
        {
            got["outcome"] = "deny";
        }
        catch (UnavailableException)
        {
            got["outcome"] = "unavailable";
        }

        return got;
    }

    [Fact]
    public async Task Calls()
    {
        using var client = Client(Servers.Url);
        var cases = Servers.Cases()["calls"]!.AsArray();
        foreach (var test in cases)
        {
            var name = (string)test!["name"]!;
            var method = (string)test["call"]!;
            var args = test["args"]!;
            var expect = test["expect"]!.AsObject();
            var got = await Run(client, method, args);
            foreach (var key in new[] { "outcome", "result", "model", "fallbacks" })
            {
                if (expect.ContainsKey(key))
                {
                    Assert.True(got.ContainsKey(key), $"{name}: no {key}");
                    Assert.True(JsonNode.DeepEquals(expect[key], got[key]), $"{name}: {key} {got.ToJsonString()}");
                }
            }

            if ((string?)expect["has"] is { } has)
            {
                Assert.NotNull(got[has]);
            }

            if ((string?)expect["same"] is { } same)
            {
                var again = args.DeepClone().AsObject();
                foreach (var (key, value) in test["repeat"]!.AsObject())
                {
                    again[key] = value?.DeepClone();
                }

                Assert.NotNull(got[same]);
                Assert.Equal((string?)got[same], (string?)(await Run(client, method, again))[same]);
            }
        }

        Assert.Equal(12, cases.Count);
    }

    public static TheoryData<string> GuardCases() => Names(Servers.Cases()["guard"]!, "name");

    [Theory]
    [MemberData(nameof(GuardCases))]
    public async Task Guard(string name)
    {
        var test = Servers.Cases()["guard"]!.AsArray().Single(c => (string)c!["name"]! == name)!.AsObject();
        using var client = Client((string?)test["base"] ?? Servers.Url);
        var expect = test["expect"]!.AsObject();
        var runs = 0;
        var own = new InvalidOperationException("boom");
        Task<JsonNode?> Function(CancellationToken _)
        {
            runs++;
            // Thrown synchronously on purpose: it must be reported and rethrown all the same.
            return test.ContainsKey("function_fails")
                ? throw own
                : Task.FromResult(test["function_returns"]?.DeepClone());
        }

        var call = Call(test["args"]!);
        switch ((string?)expect["error"])
        {
            case null:
                Assert.True(JsonNode.DeepEquals(expect["returns"], await client.GuardAsync(call, Function)));
                break;
            case "the function's own":
                Assert.Same(own, await Assert.ThrowsAsync<InvalidOperationException>(
                    () => client.GuardAsync(call, Function)));
                break;
            case "refused":
                await Assert.ThrowsAsync<RefusedException>(() => client.GuardAsync(call, Function));
                break;
            case "pending":
                await Assert.ThrowsAsync<PendingApprovalException>(() => client.GuardAsync(call, Function));
                break;
            case "unavailable":
                await Assert.ThrowsAsync<UnavailableException>(() => client.GuardAsync(call, Function));
                break;
            default:
                Assert.Fail("unknown error");
                break;
        }

        Assert.Equal((int)expect["runs"]!, runs);
    }

    public static TheoryData<string> Faults()
    {
        var data = new TheoryData<string>();
        foreach (var path in Servers.Cases()["faults"]!["paths"]!.AsArray())
        {
            data.Add((string)path!);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Faults))]
    public async Task Fault(string path)
    {
        using var client = Client(Servers.FaultUrl + path);
        var call = new ToolCall("test/f", "search", []);
        await Assert.ThrowsAsync<UnavailableException>(() => client.AuthorizeAsync(call));
        await Assert.ThrowsAsync<UnavailableException>(() => client.CheckResultAsync(call, 1));
        await Assert.ThrowsAsync<UnavailableException>(
            () => client.ResolveModelAsync(new ModelRequest("test/f", "chat")));
        var runs = 0;
        var stopped = await Assert.ThrowsAsync<UnavailableException>(
            () => client.GuardAsync(call, _ => Task.FromResult<JsonNode?>(++runs)));
        Assert.Equal(0, runs);
        Assert.DoesNotContain(Servers.Token, stopped.ToString());
        Assert.Equal(0, await Servers.Redirected());
    }

    [Fact]
    public void Construction()
    {
        var construction = Servers.Cases()["construction"]!;
        var refused = construction["refused"]!.AsArray();
        for (var i = 0; i < refused.Count; i++)
        {
            var url = (string)refused[i]!;
            Assert.Throws<ArgumentException>(() => new MarshalClient(url, "t"));
            var plain = new MarshalClientOptions { AllowPlainHttp = true };
            if (i < 2)
            {
                new MarshalClient(url, "t", plain).Dispose();
            }
            else
            {
                Assert.Throws<ArgumentException>(() => new MarshalClient(url, "t", plain));
            }
        }

        foreach (var url in construction["accepted"]!.AsArray())
        {
            new MarshalClient((string)url!, "t").Dispose();
        }
    }

    private static TheoryData<string> Names(JsonNode cases, string key)
    {
        var data = new TheoryData<string>();
        foreach (var test in cases.AsArray())
        {
            data.Add((string)test![key]!);
        }

        return data;
    }
}
