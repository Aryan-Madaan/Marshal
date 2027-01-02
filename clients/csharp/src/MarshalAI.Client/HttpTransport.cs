using System.Diagnostics.Tracing;
using System.Net;
using System.Net.Http.Headers;

namespace MarshalAI;

/// <summary>The default transport, on <see cref="HttpClient"/>.</summary>
internal sealed class HttpTransport : ITransport, IDisposable
{
    private readonly HttpClient _http;

    public HttpTransport(IWebProxy? proxy) =>
        _http = new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            // Without this the system's proxy settings would be picked up.
            UseProxy = proxy is not null,
            Proxy = proxy,
            MaxResponseHeadersLength = 64, // KiB
            // The server closes idle connections after 2 seconds.
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(1),
            // So that a long-lived client notices DNS changes.
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        })
        {
            Timeout = Timeout.InfiniteTimeSpan, // the client's token carries the total timeout
        };

    public async Task<TransportReply> PostAsync(
        Uri url, IReadOnlyDictionary<string, string> headers, byte[] body, CancellationToken cancellationToken)
    {
        if (NetworkInternalsAreTraced())
        {
            throw new InvalidOperationException(
                "verbose Private.InternalDiagnostics.System.Net tracing would write the Marshal token: turn it off");
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new ByteArrayContent(body) };
        foreach (var (name, value) in headers)
        {
            if (name == "Content-Type")
            {
                request.Content.Headers.ContentType = new MediaTypeHeaderValue(value);
            }
            else
            {
                request.Headers.TryAddWithoutValidation(name, value);
            }
        }

        using var response = await _http
            .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var reply = new MemoryStream();
        var buffer = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (reply.Length + read > Json.MaxBytes)
            {
                throw new IOException("reply is larger than 1 MiB");
            }

            reply.Write(buffer, 0, read);
        }

        return new TransportReply((int)response.StatusCode, reply.ToArray());
    }

    // .NET's internal network traces dump requests, Authorization included, and can't be
    // told to redact it. So nothing is sent while one is on: a listener or dotnet-trace.
    private static bool NetworkInternalsAreTraced()
    {
        foreach (var source in EventSource.GetSources())
        {
            if (source.Name.StartsWith("Private.InternalDiagnostics.System.Net.", StringComparison.Ordinal) &&
                source.IsEnabled(EventLevel.Verbose, EventKeywords.All))
            {
                return true;
            }
        }

        return false;
    }

    public void Dispose() => _http.Dispose();
}
