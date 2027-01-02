using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;
using MarshalAI;
using MarshalAI.Tests;

// Each round opens two connections; many more would run a machine out of ports.
const int Warmup = 2000, Rounds = 2000;
var call = new ToolCall("test/b", "search", new JsonObject { ["q"] = "parcels", ["limit"] = 10 });
var body = """{"principal":"test/b","tool":"search","arguments":{"q":"parcels","limit":10}}"""u8.ToArray();
using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false });
using var client = new MarshalClient(Servers.Url, Servers.Token);
var raw = new double[Rounds];
var ours = new double[Rounds];
for (var i = -Warmup; i < Rounds; i++)
{
    var start = Stopwatch.GetTimestamp();
    using (var request = new HttpRequestMessage(HttpMethod.Post, Servers.Url + "/v1/tools/authorize"))
    {
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Servers.Token);
        request.Content = new ByteArrayContent(body);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var response = await http.SendAsync(request);
        response.EnsureSuccessStatusCode();
    }

    var middle = Stopwatch.GetTimestamp();
    if (!(await client.AuthorizeAsync(call)).Allowed)
    {
        throw new InvalidOperationException("refused");
    }

    if (i >= 0)
    {
        raw[i] = Stopwatch.GetElapsedTime(start, middle).TotalMicroseconds;
        ours[i] = Stopwatch.GetElapsedTime(middle).TotalMicroseconds;
    }
}

Print("raw request", raw);
Print("AuthorizeAsync", ours);

// Without the network: everything the client itself does.
using var offline = new MarshalClient(
    "http://localhost:1", "t", new MarshalClientOptions { Transport = new Canned() });
const int Calls = 200_000;
for (var round = 0; round < 3; round++)
{
    var start = Stopwatch.GetTimestamp();
    for (var i = 0; i < Calls; i++)
    {
        await offline.AuthorizeAsync(call);
    }

    Console.WriteLine(
        $"without the network: {Stopwatch.GetElapsedTime(start).TotalMicroseconds / Calls:F2} us per authorize");
}

static void Print(string name, double[] micros)
{
    Array.Sort(micros);
    Console.WriteLine(
        $"{name,-18} median {micros[micros.Length / 2],7:F1} us   p99 {micros[micros.Length * 99 / 100],7:F1} us");
}

internal sealed class Canned : ITransport
{
    private static readonly Task<TransportReply> Allow = Task.FromResult(
        new TransportReply(200, Encoding.UTF8.GetBytes("""{"decision":"allow","reason":"risk tier low"}""")));

    public Task<TransportReply> PostAsync(
        Uri url, IReadOnlyDictionary<string, string> headers, byte[] body, CancellationToken cancellationToken) => Allow;
}
