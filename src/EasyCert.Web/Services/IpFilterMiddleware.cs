using System.Net;
using Microsoft.Extensions.Options;

namespace EasyCert.Web.Services;

/// <summary>Rejects clients outside the allowed networks before anything else runs.</summary>
public sealed class IpFilterMiddleware(RequestDelegate next, IOptions<WebOptions> options, ILogger<IpFilterMiddleware> logger)
{
    private readonly List<IPNetwork> _networks = (options.Value.AllowedNetworks.Count > 0 ? options.Value.AllowedNetworks : WebOptions.DefaultAllowedNetworks).Select(IPNetwork.Parse).ToList();

    public async Task InvokeAsync(HttpContext context)
    {
        if (!IsAllowed(context.Connection.RemoteIpAddress))
        {
            logger.LogWarning("Blocked request from {Ip} to {Path}", context.Connection.RemoteIpAddress, context.Request.Path);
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
