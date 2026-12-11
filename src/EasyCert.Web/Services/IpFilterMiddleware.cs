using System.Net;
using Microsoft.Extensions.Options;

namespace EasyCert.Web.Services;

/// <summary>Rejects clients outside the allowed networks before anything else runs.</summary>
public sealed class IpFilterMiddleware(RequestDelegate next, IOptions<WebOptions> options, ILogger<IpFilterMiddleware> logger)
{
    private readonly List<IPNetwork> _networks = Parse(options.Value.AllowedNetworks);

    /// <summary>Entries may hold several comma-separated networks; none at all means the private ranges.</summary>
    public static List<IPNetwork> Parse(IEnumerable<string> entries)
    {
        var list = entries
            .SelectMany(e => e.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .ToList();
        return (list.Count > 0 ? list : WebOptions.DefaultAllowedNetworks).Select(IPNetwork.Parse).ToList();
    }

    public async Task InvokeAsync(HttpContext context)
    {
        if (!IsAllowed(context.Connection.RemoteIpAddress))
        {
            // The path comes from the client: line breaks removed so that it cannot forge log lines.
            var path = (context.Request.Path.Value ?? "").Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal);
            logger.LogWarning("Blocked request from {Ip} to {Path}", context.Connection.RemoteIpAddress, path);
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            await context.Response.WriteAsync("Access from this network is not allowed.");
            return;
        }

        await next(context);
    }

    public bool IsAllowed(IPAddress? address)
    {
        if (address is null)
        {
            return false;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return _networks.Any(n => n.Contains(address));
    }
}
