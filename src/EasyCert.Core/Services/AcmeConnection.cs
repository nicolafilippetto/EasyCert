using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using EasyCert.Acme;

namespace EasyCert.Core.Services;

/// <summary>
/// Opens the connections to the CAs. The directory URL is chosen by an administrator, but the other URLs come
/// from the CA's answers: on any host other than the directory's own they must lead to a public address, so a CA
/// cannot make the core call services of the internal network. The addresses are checked on the very connection
/// that is opened, so a DNS name that changes its answer does not get around it. An internal CA works as long
/// as its URLs are on the host of its directory. Through an HTTP proxy the proxy resolves the names and decides.
/// </summary>
public static class AcmeConnection
{
    public static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken ct)
    {
        var endpoint = context.DnsEndPoint;
        var addresses = IPAddress.TryParse(endpoint.Host, out var literal)
            ? [literal]
            : await Dns.GetHostAddressesAsync(endpoint.Host, ct);
        var request = context.InitialRequestMessage;
        request.Options.TryGetValue(AcmeClient.DirectoryHost, out var directoryHost);
        Check(request.RequestUri!.IdnHost, endpoint.Host, directoryHost, addresses);

        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(addresses, endpoint.Port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>Throws when a request to another host than the directory's would go to an internal address.</summary>
    internal static void Check(string requestHost, string connectHost, string? directoryHost, IReadOnlyCollection<IPAddress> addresses)
    {
        static string Bare(string host) => host.Trim('[', ']').TrimEnd('.');
        bool Same(string a, string b) => string.Equals(Bare(a), Bare(b), StringComparison.OrdinalIgnoreCase);

        var throughProxy = !Same(requestHost, connectHost);
        if (throughProxy || (directoryHost is not null && Same(requestHost, directoryHost)))
        {
            return;
        }

        if (addresses.FirstOrDefault(IsInternal) is { } address)
        {
            throw new HttpRequestException($"The CA gave an URL on {requestHost}, which is not the host of its directory and has the internal address {address}: refused.");
        }
    }

    /// <summary>Loopback, private, link-local, shared, multicast and reserved addresses.</summary>
    internal static bool IsInternal(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        var b = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return b[0] is 0 or 10 or 127 or >= 224
                || (b[0] == 100 && b[1] is >= 64 and <= 127)
                || (b[0] == 169 && b[1] == 254)
                || (b[0] == 172 && b[1] is >= 16 and <= 31)
                || (b[0] == 192 && b[1] == 168);
        }

        // NAT64 (64:ff9b::/96): the address that counts is the IPv4 one at the end.
        if (b.AsSpan(0, 12).SequenceEqual(new byte[] { 0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0 }))
        {
            return IsInternal(new IPAddress(b.AsSpan(12)));
        }

        return IPAddress.IsLoopback(address) || address.Equals(IPAddress.IPv6Any)
            || address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6UniqueLocal || address.IsIPv6Multicast;
    }
}
