namespace MarshalAI;

/// <summary>An HTTP status and body.</summary>
/// <param name="Status">The status code.</param>
/// <param name="Body">The reply body.</param>
public sealed record TransportReply(int Status, byte[] Body);

/// <summary>
/// Sends one POST. Replace it to test your code without a server. An implementation
/// must not follow redirects or retry, must stop when cancelled, and must not log
/// the headers: they carry the token.
/// </summary>
public interface ITransport
{
    /// <summary>Posts <paramref name="body"/> once.</summary>
    Task<TransportReply> PostAsync(
        Uri url, IReadOnlyDictionary<string, string> headers, byte[] body, CancellationToken cancellationToken);
}
