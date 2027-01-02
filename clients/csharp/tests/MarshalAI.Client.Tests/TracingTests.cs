using System.Diagnostics.Tracing;
using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace MarshalAI.Tests;

/// <summary>Turns on every .NET network trace. Alone, because traces are process wide.</summary>
[CollectionDefinition("tracing", DisableParallelization = true)]
public class TracingCollection;

[Collection("tracing")]
public class TracingTests
{
    private sealed class Listener(EventLevel level, string prefix) : EventListener
    {
        private readonly StringBuilder _text = new();

        // Settable after the base constructor, which already reports existing sources.
        public string Text
        {
            get
            {
                lock (_text)
                {
                    return _text.ToString();
                }
            }
        }

        public void Start()
        {
            foreach (var source in EventSource.GetSources())
            {
                if (source.Name.StartsWith(prefix, StringComparison.Ordinal))
                {
                    EnableEvents(source, level, EventKeywords.All);
                }
            }
        }

        protected override void OnEventWritten(EventWrittenEventArgs written)
        {
            if (_text is null || written.Payload is null)
            {
                return;
            }

            lock (_text)
            {
                foreach (var item in written.Payload)
                {
                    _text.AppendLine(item is byte[] bytes ? Encoding.ASCII.GetString(bytes) : item?.ToString());
                }
            }
        }
    }

    [Fact]
    public async Task TheTokenNeverReachesATrace()
    {
        using var client = new MarshalClient(Servers.Url, Servers.Token);
        var call = new ToolCall("test/trace", "search", new JsonObject());
        await client.AuthorizeAsync(call); // so the sources exist

        // The public traces are harmless: requests go through and hold no token.
        using (var ordinary = new Listener(EventLevel.LogAlways, "System.Net"))
        {
            ordinary.Start();
            await client.AuthorizeAsync(call);
            Assert.NotEmpty(ordinary.Text);
            Assert.DoesNotContain(Servers.Token, ordinary.Text);
        }

        using (var internals = new Listener(EventLevel.Verbose, "Private.InternalDiagnostics.System.Net."))
        {
            internals.Start();
            var refused = await Assert.ThrowsAsync<UnavailableException>(() => client.AuthorizeAsync(call));
            Assert.Contains("tracing", refused.InnerException!.Message);
            Assert.DoesNotContain(Servers.Token, internals.Text);
        }

        Assert.True((await client.AuthorizeAsync(call)).Allowed);
    }
}
