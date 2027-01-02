using System.Net;

namespace MarshalAI;

/// <summary>Checks the configured address before a token is ever sent to it.</summary>
internal static class Endpoint
{
    /// <summary>
    /// The base address without a trailing slash. Errors never quote it: it may hold a password.
    /// </summary>
    public static string Check(string url, bool allowPlainHttp, bool proxied)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            throw new ArgumentException("the Marshal address is not a URL");
        }

        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException("the Marshal address must start with https:// or http://");
        }

        if (uri.Host.Length == 0 || uri.UserInfo.Length > 0 || uri.Query.Length > 0 || uri.Fragment.Length > 0)
        {
            throw new ArgumentException(
                "the Marshal address must be scheme://host[:port][/path], without user, query or fragment");
        }

        if (uri.Scheme == Uri.UriSchemeHttp && !allowPlainHttp)
        {
            if (!IsLoopback(uri))
            {
                throw new ArgumentException(
                    "plain http would send the token in the clear: use https, or set AllowPlainHttp");
            }

            if (proxied)
            {
                throw new ArgumentException(
                    "plain http through a proxy shows it the token: use https, or set AllowPlainHttp");
            }
        }

        return uri.GetLeftPart(UriPartial.Path).TrimEnd('/');
    }

    private static bool IsLoopback(Uri uri) => uri.HostNameType switch
    {
        UriHostNameType.Dns => uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase),
        UriHostNameType.IPv4 => IPAddress.Parse(uri.Host).GetAddressBytes()[0] == 127,
        UriHostNameType.IPv6 => IPAddress.Parse(uri.DnsSafeHost).Equals(IPAddress.IPv6Loopback),
        _ => false,
    };
}
