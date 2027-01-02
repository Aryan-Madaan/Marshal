using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Xunit;

namespace MarshalAI.Tests;

internal sealed record Parcel(string Id, double Weight);

[JsonSerializable(typeof(Parcel))]
internal sealed partial class TestJson : JsonSerializerContext;

public class SafetyTests
{
    private const string Token = "made-up-test-token";
    private const string Allow = """{"decision":"allow","result":1,"model":"m"}""";

    private static ToolCall Search => new("test/s", "search", new JsonObject { ["q"] = "x" });

    private sealed class Fake(Func<Uri, byte[], CancellationToken, Task<TransportReply>> answer) : ITransport
    {
        public List<string> Paths { get; } = [];

        public List<string> Bodies { get; } = [];

        public Task<TransportReply> PostAsync(
            Uri url, IReadOnlyDictionary<string, string> headers, byte[] body, CancellationToken cancellationToken)
        {
            Assert.Equal("Bearer " + Token, headers["Authorization"]);
            Paths.Add(url.AbsolutePath);
            Bodies.Add(Encoding.UTF8.GetString(body));
            return answer(url, body, cancellationToken);
        }
    }

    private static Fake Says(Func<string, (int Status, string Body)> answer) => new((url, _, _) =>
    {
        var (status, body) = answer(url.AbsolutePath);
        return Task.FromResult(new TransportReply(status, Encoding.UTF8.GetBytes(body)));
    });

    private static Fake Failing(string path) => Says(asked => (asked == path ? 500 : 200, Allow));

    private static MarshalClient With(ITransport transport, Action<UnavailableException>? told = null) =>
        new("http://localhost:1", Token, new MarshalClientOptions { Transport = transport, OnReportFailure = told });

    private static MarshalClient At(string url, int seconds = 1, IWebProxy? proxy = null, bool plain = false) =>
        new(url, Token, new MarshalClientOptions
        {
            Timeout = TimeSpan.FromSeconds(seconds),
            Proxy = proxy,
            AllowPlainHttp = plain,
        });

    private static Task<JsonNode?> One(CancellationToken _) => Task.FromResult<JsonNode?>(1);

    [Fact]
    public async Task FunctionRunsOnNothingButAllow()
    {
        var answers = new List<ITransport>();
        foreach (var body in new[]
        {
            "{}", "null", "\"allow\"", """{"decision":"ALLOW"}""", """{"decision":"allow "}""",
            """{"decision":null}""", """{"decision":["allow"]}""", """{"decision":"deny","decision":"allow"}""",
            """{"decision":"allow","x":{"a":1,"a":2}}""",
            """{"decision":"allow","decision":"allow"}""", """{"decision":"allow","\u0064ecision":"deny"}""", """{"decision":"allow"}x""", """{"decision":"allow",}""",
            """{"Decision":"allow"}""", """{"decision":"pending"}""", """{"decision":"pending","approval_id":""}""",
            """{"decision":"allow","n":NaN}""", """{"decision":"allow","reason":"\ud800"}""",
            """{"decision":"deny"}""", """{"decision":"pending","approval_id":"a1"}""",
            "{\"decision\":\"allow\",\"pad\":\"" + new string('x', 1 << 20) + "\"}",
            "{\"decision\":\"allow\",\"deep\":" + new string('[', 100) + new string(']', 100) + "}",
        })
        {
            answers.Add(Says(_ => (200, body)));
        }

        foreach (var status in new[] { 100, 201, 202, 204, 301, 302, 307, 400, 401, 403, 404, 500, 503 })
        {
            answers.Add(Says(_ => (status, Allow)));
        }

        answers.Add(new Fake((_, _, _) => throw new IOException("reset")));
        answers.Add(new Fake((_, _, _) => throw new InvalidOperationException("broken transport")));
        answers.Add(new Fake((_, _, _) => Task.FromResult<TransportReply>(null!)));
        answers.Add(new Fake((_, _, _) => Task.FromResult(new TransportReply(200, [0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]))));

        foreach (var answer in answers)
        {
            var runs = 0;
            using var client = With(answer);
            var stopped = await Assert.ThrowsAnyAsync<MarshalException>(
                () => client.GuardAsync(Search, _ => Task.FromResult<JsonNode?>(++runs)));
            Assert.Equal(0, runs);
            Assert.False(stopped.ToolRan);
            Assert.DoesNotContain(Token, stopped.ToString());
        }
    }

    [Fact]
    public async Task TokenNeverShows()
    {
        using var client = With(Says(_ => (200, $$"""{"decision":"deny","reason":"echo {{Token}}"}""")));
        Assert.DoesNotContain(Token, client.ToString());
        var refused = await Assert.ThrowsAsync<RefusedException>(() => client.GuardAsync(Search, One));
        Assert.DoesNotContain(Token, refused.ToString());
        Assert.DoesNotContain(Token, refused.Reason);
        foreach (var bad in new[] { Token + "\n", "a b", "", null, "é" + Token })
        {
            var e = Assert.Throws<ArgumentException>(() => new MarshalClient("https://marshal.example", bad!));
            Assert.DoesNotContain(Token, e.ToString());
        }

        var url = Assert.Throws<ArgumentException>(() => new MarshalClient($"http://u:{Token}@localhost", "t"));
        Assert.DoesNotContain(Token, url.ToString());
        using var nobody = At("http://127.0.0.1:1");
        var down = await Assert.ThrowsAsync<UnavailableException>(() => nobody.AuthorizeAsync(Search));
        Assert.DoesNotContain(Token, down.ToString());
    }

    [Theory]
    [InlineData("http://127.0.0.1.example.com")]
    [InlineData("http://0.0.0.0")]
    [InlineData("http://localhost.example.com")]
    [InlineData("http://[::ffff:127.0.0.1]")]
    [InlineData("http://localhost@marshal.example")]
    [InlineData("https://marshal.example?x=1")]
    [InlineData("https://marshal.example#x")]
    [InlineData("/path")]
    [InlineData("localhost:8787")]
    [InlineData(null)]
    public void MoreRefusedAddresses(string? url) =>
        Assert.Throws<ArgumentException>(() => new MarshalClient(url!, "t"));

    [Fact]
    public void Settings()
    {
        new MarshalClient("HTTP://LocalHost:8787/prefix/", "t").Dispose();
        new MarshalClient("http://127.9.9.9", "t").Dispose();
        var proxy = new WebProxy("http://proxy.example:3128");
        Assert.Throws<ArgumentException>(() => At("http://localhost", proxy: proxy));
        At("https://marshal.example", proxy: proxy).Dispose();
        Assert.Throws<ArgumentException>(() => At("http://localhost", seconds: 0));
    }

    [Fact]
    public async Task ProxyIsUsedOnlyWhenSet()
    {
        using var proxy = new RawServer(async (_, stream, stop) =>
        {
            await RawServer.Reply(stream, Allow, stop);
            return true;
        });
        var before = HttpClient.DefaultProxy;
        HttpClient.DefaultProxy = new WebProxy(proxy.Url);
        try
        {
            using var direct = At("http://marshal.invalid", plain: true);
            await Assert.ThrowsAsync<UnavailableException>(() => direct.AuthorizeAsync(Search));
            Assert.Empty(proxy.Requests);
        }
        finally
        {
            HttpClient.DefaultProxy = before;
        }

        using var through = At("http://marshal.invalid", seconds: 5, proxy: new WebProxy(proxy.Url), plain: true);
        Assert.True((await through.AuthorizeAsync(Search)).Allowed);
        Assert.StartsWith("POST http://marshal.invalid/v1/tools/authorize ", proxy.Requests.Single());
    }

    [Fact]
    public async Task NothingIsRetried()
    {
        // The first connection answers once and stays open; then it is closed unanswered.
        using var server = new RawServer(async (n, stream, stop) =>
        {
            if (n != 1)
            {
                return false;
            }

            await RawServer.Reply(stream, Allow, stop);
            return true;
        });
        using var client = At(server.Url, seconds: 5);
        Assert.True((await client.AuthorizeAsync(Search)).Allowed);
        await Assert.ThrowsAsync<UnavailableException>(() => client.AuthorizeAsync(Search));
        Assert.Equal(2, server.Requests.Count);
        Assert.Equal(1, server.Connections); // the unanswered one was a reused connection
        await Assert.ThrowsAsync<UnavailableException>(() => client.ReportToolAsync(Search, true, 1.0));
        Assert.Equal(3, server.Requests.Count);
    }

    [Fact]
    public async Task ConnectionsAreReused()
    {
        using var server = new RawServer(async (_, stream, stop) =>
        {
            await RawServer.Reply(stream, Allow, stop);
            return true;
        });
        using var client = At(server.Url, seconds: 5);
        for (var i = 0; i < 5; i++)
        {
            await client.AuthorizeAsync(Search);
        }

        Assert.Equal(5, server.Requests.Count);
        Assert.Equal(1, server.Connections);
    }

    [Fact]
    public async Task TimeoutAndSizeCoverTheWholeReply()
    {
        using var stalled = new RawServer(async (_, stream, stop) =>
        {
            await RawServer.Send(stream, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{", stop);
            await Task.Delay(30_000, stop);
            return false;
        });
        using var slow = At(stalled.Url);
        var late = await Assert.ThrowsAsync<UnavailableException>(
            () => slow.AuthorizeAsync(Search).WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Contains("timed out", late.Message);

        // No Content-Length to go by: the reply just keeps coming.
        using var endless = new RawServer(async (_, stream, stop) =>
        {
            await RawServer.Send(stream, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", stop);
            while (true)
            {
                await RawServer.Send(stream, "2000\r\n" + new string(' ', 0x2000) + "\r\n", stop);
            }
        });
        using var client = At(endless.Url, seconds: 5);
        var large = await Assert.ThrowsAsync<UnavailableException>(() => client.AuthorizeAsync(Search));
        Assert.Contains("1 MiB", large.InnerException!.Message);
    }

    [Fact]
    public async Task CancellingCancelsTheRequest()
    {
        var arrived = new TaskCompletionSource();
        var dropped = new TaskCompletionSource();
        using var server = new RawServer(async (_, stream, stop) =>
        {
            arrived.SetResult();
            // Reads nothing until the client closes the connection.
            try
            {
                await stream.ReadAtLeastAsync(new byte[1], 1, throwOnEndOfStream: false, stop);
            }
            finally
            {
                dropped.TrySetResult();
            }

            return false;
        });
        using var client = At(server.Url, seconds: 30);
        using var cancel = new CancellationTokenSource();
        var runs = 0;
        var guarded = client.GuardAsync(Search, _ => Task.FromResult<JsonNode?>(++runs), cancel.Token);
        await arrived.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => guarded);
        await dropped.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(0, runs);
    }

    [Fact]
    public async Task CancelledBeforehandSendsNothing()
    {
        var fake = Failing("");
        using var client = With(fake);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.AuthorizeAsync(Search, new CancellationToken(true)));
        Assert.Empty(fake.Paths);
    }

    [Fact]
    public async Task CancelledWhileAskingDoesNotStartTheTool()
    {
        using var cancel = new CancellationTokenSource();
        using var client = With(Says(_ =>
        {
            cancel.Cancel();
            return (200, Allow);
        }));
        var runs = 0;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.GuardAsync(Search, _ => Task.FromResult<JsonNode?>(++runs), cancel.Token));
        Assert.Equal(0, runs);
    }

    [Fact]
    public async Task CancelledDuringTheToolStillReportsIt()
    {
        var fake = Failing("");
        using var client = With(fake);
        using var cancel = new CancellationTokenSource();
        var after = await Assert.ThrowsAsync<UnavailableException>(() => client.GuardAsync(Search, _ =>
        {
            cancel.Cancel();
            return Task.FromResult<JsonNode?>(1);
        }, cancel.Token));
        Assert.True(after.ToolRan);
        Assert.Equal(["/v1/tools/authorize", "/v1/tools/outcome"], fake.Paths);

        using var again = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GuardAsync(Search, token =>
        {
            again.Cancel();
            token.ThrowIfCancellationRequested();
            return Task.FromResult<JsonNode?>(1);
        }, again.Token));
        Assert.Equal("/v1/tools/outcome", fake.Paths[^1]);
        Assert.Contains("\"success\":false", fake.Bodies[^1]);
        Assert.Contains("\"error\":\"OperationCanceledException\"", fake.Bodies[^1]);
    }

    [Fact]
    public async Task FailedReportNeitherHidesNorRepeatsTheCall()
    {
        var fake = Failing("/v1/tools/outcome");
        var told = 0;
        using var client = With(fake, _ =>
        {
            told++;
            throw new InvalidOperationException("a broken callback");
        });
        var runs = 0;
        var result = await client.GuardAsync(Search, _ => Task.FromResult<JsonNode?>(++runs));
        Assert.Equal(1, (int)result!);
        Assert.Equal(1, runs);
        Assert.Equal(1, told);
        Assert.Equal(["/v1/tools/authorize", "/v1/tools/outcome", "/v1/tools/result"], fake.Paths);
        var own = new IOException("card 4111");
        Assert.Same(own, await Assert.ThrowsAsync<IOException>(
            () => client.GuardAsync(Search, async _ => { await Task.Yield(); throw own; })));
        Assert.Contains("\"error\":\"IOException\"", fake.Bodies[^1]);
        Assert.DoesNotContain("4111", string.Concat(fake.Bodies));
    }

    [Fact]
    public async Task FailedResultCheckWithholdsAndSaysTheToolRan()
    {
        using var broken = With(Failing("/v1/tools/result"));
        Assert.True((await Assert.ThrowsAsync<UnavailableException>(() => broken.GuardAsync(Search, One))).ToolRan);
        using var refusing = With(Says(path =>
            (200, path.EndsWith("result", StringComparison.Ordinal) ? """{"decision":"deny","reason":"r"}""" : Allow)));
        Assert.True((await Assert.ThrowsAsync<RefusedException>(() => refusing.GuardAsync(Search, One))).ToolRan);
        using var fine = With(Failing(""));
        var unwritable = await Assert.ThrowsAsync<UnavailableException>(
            () => fine.GuardAsync(Search, _ => Task.FromResult<JsonNode?>(JsonValue.Create(double.NaN))));
        Assert.True(unwritable.ToolRan);
    }

    [Fact]
    public async Task OnlySetFieldsAreSentAndArgumentsAreSnapshotted()
    {
        var fake = Failing("");
        using var client = With(fake);
        var arguments = new JsonObject { ["q"] = "x" };
        await client.GuardAsync(new ToolCall("test/s", "search", arguments), _ =>
        {
            arguments["q"] = "changed";
            return Task.FromResult<JsonNode?>(1);
        });
        Assert.Equal("""{"principal":"test/s","tool":"search","arguments":{"q":"x"}}""", fake.Bodies[0]);
        Assert.DoesNotContain("changed", string.Concat(fake.Bodies));
        await client.ResolveModelAsync(new ModelRequest("test/s", "chat") { RunId = "r1" });
        Assert.Equal("""{"principal":"test/s","logical_name":"chat","run_id":"r1"}""", fake.Bodies[^1]);
    }

    [Fact]
    public async Task ArgumentsArriveUnchanged()
    {
        var fake = Failing("");
        using var client = With(fake);
        var arguments = JsonNode.Parse(
            """{"parsed":[1,1.0,1e3,123456789012345678901234567890,"a\u0041",true,null]}""")!.AsObject();
        arguments["double"] = 1.0;
        arguments["float"] = 0.1f;
        arguments["decimal"] = 19.99m;
        arguments["long"] = long.MinValue;
        arguments["char"] = JsonValue.Create('c');
        await client.AuthorizeAsync(new ToolCall("test/s", "search", arguments));
        Assert.Contains(
            """
            "arguments":{"parsed":[1,1.0,1e3,123456789012345678901234567890,"aA",true,null],"double":1.0,"float":0.1,"decimal":19.99,"long":-9223372036854775808,"char":"c"}
            """,
            fake.Bodies[0]);

        var sent = fake.Bodies.Count;
        foreach (var bad in new JsonNode?[]
        {
            JsonValue.Create(double.NaN), JsonValue.Create(float.PositiveInfinity), JsonValue.Create("\ud800"),
            JsonValue.Create('\udc00'), JsonValue.Create(0.1000000000000000000001m),
            new JsonObject { ["\ud800"] = 1 }, JsonNode.Parse("[\"\\ud800\"]"),
        })
        {
            await Assert.ThrowsAsync<ArgumentException>(
                () => client.AuthorizeAsync(new ToolCall("test/s", "search", new JsonObject { ["v"] = bad })));
        }

        await Assert.ThrowsAsync<ArgumentException>(
            () => client.AuthorizeAsync(new ToolCall("test/\ud800", "search", [])));
        Assert.Equal(sent, fake.Bodies.Count);
    }

    [Fact]
    public async Task TypedResults()
    {
        using var client = new MarshalClient(Servers.Url, Servers.Token);
        var parcel = await client.GuardAsync(
            new ToolCall("test/t", "search", []), _ => Task.FromResult(new Parcel("p1", 2.0)),
            TestJson.Default.Parcel);
        Assert.Equal(new Parcel("p1", 2.0), parcel);
    }

    [Fact]
    public async Task ValuesSurviveTheRealServer()
    {
        using var client = new MarshalClient(Servers.Url, Servers.Token);
        var value = JsonNode.Parse(
            """{"big":123456789012345678901234567890,"x":19.99,"t":"₹ é 😀 \" \\ \n \u0000 </x>","n":[[{"d":true}],null]}""")!
            .AsObject();
        var back = await client.CheckResultAsync(new ToolCall("test/j", "search", []), value.DeepClone());
        Assert.True(JsonNode.DeepEquals(value, back), back!.ToJsonString());
        var pending = new ToolCall("test/j", "refund", value);
        Assert.Equal(
            (await client.AuthorizeAsync(pending)).ApprovalId, (await client.AuthorizeAsync(pending)).ApprovalId);
        var caller = new ModelCaller("test/j", "small") { OnBehalfOf = ["ann"], RunId = "r-2" };
        await client.ReportUsageAsync(caller, 1, 2);
        await client.ReportModelAsync(caller, true);
        await client.ReportToolAsync(new ToolCall("test/j", "search", []), true);
        var model = await client.ResolveModelAsync(new ModelRequest("test/j", "chat")
        {
            OnBehalfOf = ["ann"],
            Context = new JsonObject { ["max_output_tokens"] = 10 },
            RunId = "r-3",
        });
        Assert.True(model.Allowed);
    }

    [Fact]
    public async Task ConcurrentUse()
    {
        using var client = new MarshalClient(
            Servers.Url, Servers.Token, new MarshalClientOptions { Timeout = TimeSpan.FromSeconds(30) });
        using var gate = new SemaphoreSlim(16);
        var calls = Enumerable.Range(0, 200).Select(async n =>
        {
            await gate.WaitAsync();
            try
            {
                var call = new ToolCall(
                    "test/c" + n, n % 2 == 0 ? "search" : "wipe_disk", new JsonObject { ["n"] = n });
                return (int)(await client.GuardAsync(call, _ => Task.FromResult<JsonNode?>(n)))!;
            }
            catch (RefusedException)
            {
                return -1;
            }
            finally
            {
                gate.Release();
            }
        }).ToArray();
        var results = await Task.WhenAll(calls);
        Assert.Equal(Enumerable.Range(0, 200).Select(n => n % 2 == 0 ? n : -1), results);
    }
}
