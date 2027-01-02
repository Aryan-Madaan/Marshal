using System.Diagnostics;
using System.Text.Json.Nodes;

namespace MarshalAI.Tests;

/// <summary>The servers of clients/conformance/server.py, started once for the whole test run.</summary>
internal static class Servers
{
    public static readonly string Conformance = Find();
    public static readonly string Url;
    public static readonly string Token;
    public static readonly string FaultUrl;

    static Servers()
    {
        var start = new ProcessStartInfo(Environment.GetEnvironmentVariable("MARSHAL_PYTHON") ?? "python3")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        };
        start.ArgumentList.Add(Path.Combine(Conformance, "server.py"));
        var process = Process.Start(start)!;
        // The server stops when its input closes, which also happens if this process dies.
        AppDomain.CurrentDomain.ProcessExit += (_, _) => process.StandardInput.Close();
        var line = process.StandardOutput.ReadLine()
            ?? throw new InvalidOperationException("the test server did not start; set MARSHAL_PYTHON");
        var info = JsonNode.Parse(line)!;
        Url = (string)info["url"]!;
        Token = (string)info["token"]!;
        FaultUrl = (string)info["fault_url"]!;
    }

    public static JsonNode Cases() => JsonNode.Parse(File.ReadAllText(Path.Combine(Conformance, "cases.json")))!;

    public static async Task<int> Redirected()
    {
        using var http = new HttpClient();
        return int.Parse(await http.GetStringAsync(FaultUrl + "/redirected"));
    }

    private static string Find()
    {
        for (var folder = new DirectoryInfo(AppContext.BaseDirectory); folder is not null; folder = folder.Parent)
        {
            var found = Path.Combine(folder.FullName, "conformance");
            if (File.Exists(Path.Combine(found, "cases.json")))
            {
                return found;
            }
        }

        throw new InvalidOperationException("clients/conformance not found");
    }
}
