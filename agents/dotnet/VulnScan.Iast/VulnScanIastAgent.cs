using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace VulnScan.Iast;

/// <summary>
/// Wave 35 — .NET IAST agent. Call <see cref="VulnScanIastAgent.Install"/> at startup,
/// or use <see cref="VulnScanIastMiddleware"/> for ASP.NET Core request/response hooks.
/// Posts to POST /api/v1/iast/events (same contract as Java/Node/Python).
/// </summary>
public static class VulnScanIastAgent
{
    private static readonly ConcurrentQueue<object> Queue = new();
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(10) };
    private static int _flushing;
    private static bool _installed;

    public static string ApiUrl { get; set; } = (Environment.GetEnvironmentVariable("VULNSCAN_URL") ?? "http://localhost:8080").TrimEnd('/');
    public static string ApiKey { get; set; } = Environment.GetEnvironmentVariable("VULNSCAN_API_KEY") ?? "";
    public static string AgentId { get; set; } = Environment.GetEnvironmentVariable("VULNSCAN_IAST_AGENT_ID") ?? $"dotnet-{Environment.ProcessId}";
    public static string AppName { get; set; } = Environment.GetEnvironmentVariable("VULNSCAN_IAST_APP") ?? "dotnet-app";
    public static bool RaspBlock { get; set; } = string.Equals(Environment.GetEnvironmentVariable("VULNSCAN_IAST_RASP_BLOCK"), "true", StringComparison.OrdinalIgnoreCase);
    public const string Version = "0.1.0";

    public static void Install()
    {
        if (_installed) return;
        _installed = true;
        Report("AGENT_START", "INFO", ".NET IAST agent started", "VulnScanIastAgent.Install", $"app={AppName}");
        _ = FlushAsync();
    }

    public static void Report(string eventType, string severity, string title, string location, string? evidence = null)
    {
        Queue.Enqueue(new
        {
            agentId = AgentId,
            appName = AppName,
            language = "dotnet",
            agentVersion = Version,
            eventType,
            severity,
            title,
            location,
            evidence = (evidence ?? "").Length > 240 ? evidence![..240] : evidence ?? ""
        });
        if (Queue.Count >= 5) _ = FlushAsync();
        if (RaspBlock && (severity is "CRITICAL" or "HIGH"))
            throw new InvalidOperationException($"[vulnscan-iast] blocked {eventType}: {title}");
    }

    public static void OnSql(string? sql)
    {
        if (string.IsNullOrEmpty(sql)) return;
        var s = sql.ToLowerInvariant();
        if (s.Contains("' or ") || s.Contains("\" or ") || s.Contains(" union select")
            || s.Contains(" drop table") || s.Contains("--") || s.Contains(" or 1=1") || s.Contains("'='"))
        {
            Report("SQL_INJECTION", "CRITICAL", "Suspicious SQL observed at runtime", "ADO.NET/EF", sql);
        }
    }

    public static void OnCommand(string? cmd)
    {
        if (string.IsNullOrEmpty(cmd)) return;
        if (Regex.IsMatch(cmd, @"[;`$|]|&&|\n|\r"))
            Report("COMMAND_INJECTION", "CRITICAL", "Suspicious process command", "Process.Start", cmd);
    }

    public static void OnHttp(string? url)
    {
        if (string.IsNullOrEmpty(url)) return;
        var u = url.ToLowerInvariant();
        if (u.Contains("169.254.169.254") || u.Contains("metadata.google")
            || u.Contains("metadata.azure.com") || u.Contains("fd00:ec2::254"))
        {
            Report("SSRF_METADATA", "CRITICAL", "Metadata endpoint access", url, "Possible SSRF to cloud metadata");
        }
        else if (u.StartsWith("http://") && !u.Contains("localhost") && !u.Contains("127.0.0.1"))
        {
            Report("CLEARTEXT_HTTP", "HIGH", "Cleartext HTTP egress", url, "Outbound HTTP without TLS");
        }
    }

    public static async Task FlushAsync()
    {
        if (Interlocked.CompareExchange(ref _flushing, 1, 0) != 0) return;
        try
        {
            var batch = new List<object>();
            while (batch.Count < 50 && Queue.TryDequeue(out var item)) batch.Add(item);
            if (batch.Count == 0) return;
            var json = JsonSerializer.Serialize(batch);
            using var req = new HttpRequestMessage(HttpMethod.Post, ApiUrl + "/api/v1/iast/events");
            req.Content = new StringContent(json, Encoding.UTF8, "application/json");
            if (!string.IsNullOrWhiteSpace(ApiKey))
                req.Headers.TryAddWithoutValidation("X-API-Key", ApiKey);
            try { await Http.SendAsync(req).ConfigureAwait(false); }
            catch { /* RASP must not crash host */ }
        }
        finally
        {
            Interlocked.Exchange(ref _flushing, 0);
        }
    }
}
