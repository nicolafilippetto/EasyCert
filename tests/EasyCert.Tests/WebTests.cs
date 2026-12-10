using System.Net;
using EasyCert.Web;
using EasyCert.Web.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace EasyCert.Tests;

public sealed class WebTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("easycert-web-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static IpFilterMiddleware Filter(params string[] networks)
        => new(_ => Task.CompletedTask, Options.Create(new WebOptions { AllowedNetworks = [.. networks] }), NullLogger<IpFilterMiddleware>.Instance);

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("10.20.30.40", true)]
    [InlineData("172.31.255.1", true)]
    [InlineData("192.168.1.10", true)]
    [InlineData("::ffff:192.168.1.10", true)]
    [InlineData("fd00::1", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("172.32.0.1", false)]
    [InlineData("2001:db8::1", false)]
    public void Ip_filter_defaults_to_private_networks(string ip, bool allowed)
        => Assert.Equal(allowed, Filter().IsAllowed(IPAddress.Parse(ip)));

    [Fact]
    public void Ip_filter_accepts_comma_separated_and_blank_entries()
    {
        Assert.True(Filter("10.1.0.0/16, 192.0.2.0/24").IsAllowed(IPAddress.Parse("192.0.2.7")));
        Assert.False(Filter("10.1.0.0/16, 192.0.2.0/24").IsAllowed(IPAddress.Parse("10.2.0.1")));
        Assert.True(Filter("").IsAllowed(IPAddress.Parse("10.2.0.1")));
    }

    [Fact]
    public async Task Ip_filter_blocks_before_the_pipeline()
    {
        var reached = false;
        var filter = new IpFilterMiddleware(_ => { reached = true; return Task.CompletedTask; }, Options.Create(new WebOptions { AllowedNetworks = ["10.0.0.0/8"] }), NullLogger<IpFilterMiddleware>.Instance);
        var ctx = new DefaultHttpContext();
        ctx.Connection.RemoteIpAddress = IPAddress.Parse("192.168.1.1");
        await filter.InvokeAsync(ctx);
        Assert.Equal(403, ctx.Response.StatusCode);
        Assert.False(reached);
        Assert.False(filter.IsAllowed(null));
    }

    private BreakGlass BreakGlassWith(string? password)
    {
        var file = Path.Combine(_dir, "bg");
        if (password is not null)
        {
            File.WriteAllText(file, password + "\n");
        }

        var options = new WebOptions { BreakGlass = { PasswordFile = file, UserName = "breakglass" } };
        return new BreakGlass(Options.Create(options), NullLogger<BreakGlass>.Instance);
    }

    [Fact]
    public void Break_glass_is_disabled_without_a_strong_password()
    {
        Assert.False(BreakGlassWith(null).Enabled);
        Assert.False(BreakGlassWith("short-password").Enabled);
        Assert.False(BreakGlassWith("short-password").Verify("breakglass", "short-password"));
    }

    [Fact]
    public void Break_glass_verifies_and_throttles()
    {
        const string password = "a-long-enough-emergency-password";
        var bg = BreakGlassWith(password);
        Assert.True(bg.Enabled);
        Assert.True(bg.Verify("BreakGlass", password));
        Assert.False(bg.Verify("someone-else", password));
        for (var i = 0; i < 4; i++)
        {
            Assert.False(bg.Verify("breakglass", "wrong"));
        }

        Assert.True(bg.IsThrottled);
        Assert.False(bg.Verify("breakglass", password));
    }
}
