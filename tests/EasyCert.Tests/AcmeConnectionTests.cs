using System.Net;
using System.Net.Sockets;
using EasyCert.Acme;
using EasyCert.Core.Services;

namespace EasyCert.Tests;

/// <summary>A CA cannot make the core call internal services through the URLs in its answers.</summary>
public class AcmeConnectionTests
{
    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("0.0.0.0", true)]
    [InlineData("10.1.2.3", true)]
    [InlineData("100.64.0.1", true)]
    [InlineData("100.128.0.1", false)]
    [InlineData("169.254.169.254", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.32.0.1", false)]
    [InlineData("192.168.1.1", true)]
    [InlineData("192.0.2.1", false)]
    [InlineData("224.0.0.1", true)]
    [InlineData("255.255.255.255", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("::1", true)]
    [InlineData("::", true)]
    [InlineData("fe80::1", true)]
    [InlineData("fd00::1", true)]
    [InlineData("ff02::1", true)]
    [InlineData("::ffff:10.0.0.1", true)]
    [InlineData("64:ff9b::a00:1", true)]
    [InlineData("64:ff9b::808:808", false)]
    [InlineData("2606:4700::1111", false)]
    public void Internal_addresses_are_recognised(string address, bool isInternal)
        => Assert.Equal(isInternal, AcmeConnection.IsInternal(IPAddress.Parse(address)));

    [Fact]
    public void Only_the_directory_host_may_be_internal()
    {
        IPAddress[] inside = [IPAddress.Parse("10.0.0.5")];
        IPAddress[] mixed = [IPAddress.Parse("8.8.8.8"), IPAddress.Parse("10.0.0.5")];

        // An internal CA, with its URLs on the host of its directory.
        AcmeConnection.Check("ca.internal", "ca.internal", "CA.internal", inside);
        AcmeConnection.Check("[fd00::5]", "fd00::5", "fd00::5", [IPAddress.Parse("fd00::5")]);
        // Another host of a public CA.
        AcmeConnection.Check("orders.ca.example", "orders.ca.example", "ca.example", [IPAddress.Parse("8.8.8.8")]);
        // Through a proxy, which may well be internal.
        AcmeConnection.Check("orders.ca.example", "proxy.internal", "ca.example", inside);

        Assert.Throws<HttpRequestException>(() => AcmeConnection.Check("vault.internal", "vault.internal", "ca.example", inside));
        Assert.Throws<HttpRequestException>(() => AcmeConnection.Check("vault.internal", "vault.internal", "ca.example", mixed));
        Assert.Throws<HttpRequestException>(() => AcmeConnection.Check("vault.internal", "vault.internal", null, inside));
    }

    [Fact]
    public async Task The_http_handler_refuses_before_connecting()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var url = new Uri($"http://localhost:{((IPEndPoint)listener.LocalEndpoint).Port}/order");
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false, ConnectCallback = AcmeConnection.ConnectAsync });
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Options.Set(AcmeClient.DirectoryHost, "ca.example");

        var ex = await Assert.ThrowsAsync<HttpRequestException>(() => http.SendAsync(request, TestContext.Current.CancellationToken));
        Assert.Contains("internal address", ex.Message, StringComparison.Ordinal);
        Assert.False(listener.Pending());

        // The same address, as the host of the directory.
        using var allowed = new HttpRequestMessage(HttpMethod.Get, url);
        allowed.Options.Set(AcmeClient.DirectoryHost, "localhost");
        var answer = http.SendAsync(allowed, TestContext.Current.CancellationToken);
        using (var client = await listener.AcceptTcpClientAsync(TestContext.Current.CancellationToken))
        {
            await client.GetStream().WriteAsync("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"u8.ToArray(), TestContext.Current.CancellationToken);
            using var response = await answer;
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        }
    }
}
