using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace MarshalAI.Tests;

/// <summary>A socket server for the faults the Python test server can't act out.</summary>
internal sealed class RawServer : IDisposable
{
    /// <summary>Answers one request. Return false to close the connection.</summary>
    public delegate Task<bool> Script(int request, NetworkStream stream, CancellationToken stop);

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();

    public ConcurrentQueue<string> Requests { get; } = new();

    public int Connections;

    public RawServer(Script script)
    {
        _listener.Start();
        _ = Accept(script);
    }

    public string Url => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";

    public static async Task Send(NetworkStream stream, string text, CancellationToken stop) =>
        await stream.WriteAsync(Encoding.UTF8.GetBytes(text), stop);

    public static Task Reply(NetworkStream stream, string body, CancellationToken stop) =>
        Send(stream, $"HTTP/1.1 200 OK\r\nContent-Length: {Encoding.UTF8.GetByteCount(body)}\r\n\r\n{body}", stop);

    private async Task Accept(Script script)
    {
        try
        {
            while (true)
            {
                var connection = await _listener.AcceptTcpClientAsync(_stop.Token);
                Interlocked.Increment(ref Connections);
                _ = Serve(connection, script);
            }
        }
        catch (Exception e) when (e is OperationCanceledException or SocketException)
        {
            // Disposed.
        }
    }

    private async Task Serve(TcpClient connection, Script script)
    {
        using var closing = connection;
        var stream = connection.GetStream();
        try
        {
            while (true)
            {
                var head = new StringBuilder();
                var one = new byte[1];
                while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
                {
                    if (await stream.ReadAsync(one, _stop.Token) == 0)
                    {
                        return;
                    }

                    head.Append((char)one[0]);
                }

                var length = Regex.Match(head.ToString(), @"(?i)content-length: (\d+)");
                var body = new byte[length.Success ? int.Parse(length.Groups[1].Value) : 0];
                await stream.ReadExactlyAsync(body, _stop.Token);
                Requests.Enqueue(head + Encoding.UTF8.GetString(body));
                if (!await script(Requests.Count, stream, _stop.Token))
                {
                    return;
                }
            }
        }
        catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException)
        {
            // The client went away, or the test ended.
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();
    }
}
