using System.Net;

namespace MarshalAI;

/// <summary>Settings for a <see cref="MarshalClient"/>. Read once, when it is created.</summary>
public sealed class MarshalClientOptions
{
    /// <summary>Total time for one request. Default 5 seconds.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>An HTTP proxy. Without it no proxy is used, whatever the system says.</summary>
    public IWebProxy? Proxy { get; set; }

    /// <summary>Permit plain http beyond loopback. The token then travels unencrypted.</summary>
    public bool AllowPlainHttp { get; set; }

    /// <summary>Replaces the HTTP layer, for tests. The client does not dispose it.</summary>
    public ITransport? Transport { get; set; }

    /// <summary>Told when a guarded call could not report what the tool did.</summary>
    public Action<UnavailableException>? OnReportFailure { get; set; }
}
