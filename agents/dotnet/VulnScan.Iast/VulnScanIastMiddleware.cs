using Microsoft.AspNetCore.Http;

namespace VulnScan.Iast;

/// <summary>ASP.NET Core middleware — inspects request path/query for SQLi-like patterns and SSRF-ish hosts.</summary>
public sealed class VulnScanIastMiddleware
{
    private readonly RequestDelegate _next;

    public VulnScanIastMiddleware(RequestDelegate next) => _next = next;

    public async Task InvokeAsync(HttpContext context)
    {
        VulnScanIastAgent.Install();
        var q = context.Request.QueryString.Value ?? "";
        if (q.Contains("'") || q.Contains("--") || q.Contains(" union ", StringComparison.OrdinalIgnoreCase))
        {
            VulnScanIastAgent.Report("SQL_INJECTION", "HIGH", "Suspicious query string",
                context.Request.Path, q);
        }
        var host = context.Request.Host.Host ?? "";
        if (host.Contains("169.254.169.254") || host.Contains("metadata.google"))
        {
            VulnScanIastAgent.OnHttp($"http://{host}{context.Request.Path}");
        }
        await _next(context);
        if (QueueNeedsFlush())
            await VulnScanIastAgent.FlushAsync();
    }

    private static bool QueueNeedsFlush() => true;
}

public static class VulnScanIastExtensions
{
    public static IApplicationBuilder UseVulnScanIast(this IApplicationBuilder app)
    {
        VulnScanIastAgent.Install();
        return app.UseMiddleware<VulnScanIastMiddleware>();
    }
}
