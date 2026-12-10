using EasyCert.Core.Data;
using EasyCert.Core.Services;

namespace EasyCert.Tests;

public class CoreTests
{
    private static CertificateVersion Version(DateTimeOffset notBefore, TimeSpan lifetime)
        => new() { NotBefore = notBefore, NotAfter = notBefore + lifetime };

    [Fact]
    public void Automatic_renewal_at_one_third_of_lifetime()
    {
        var nb = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        Assert.Equal(nb.AddDays(60), RenewalPolicy.RenewAt(Version(nb, TimeSpan.FromDays(90)), 0));
        Assert.Equal(nb.AddDays(4), RenewalPolicy.RenewAt(Version(nb, TimeSpan.FromDays(6)), 0));
        Assert.Equal(nb.AddDays(60), RenewalPolicy.RenewAt(Version(nb, TimeSpan.FromDays(90)), 30));
    }

    [Fact]
    public void Due_logic_respects_enabled_force_and_backoff()
    {
        var now = DateTimeOffset.UtcNow;
        var fresh = new ManagedCertificate { CurrentVersion = Version(now.AddDays(-1), TimeSpan.FromDays(90)) };
        Assert.False(RenewalPolicy.IsDue(fresh, now));

        var old = new ManagedCertificate { CurrentVersion = Version(now.AddDays(-70), TimeSpan.FromDays(90)) };
        Assert.True(RenewalPolicy.IsDue(old, now));
        old.NextAttemptAt = now.AddMinutes(10);
        Assert.False(RenewalPolicy.IsDue(old, now));

        Assert.True(RenewalPolicy.IsDue(new ManagedCertificate(), now));
        Assert.False(RenewalPolicy.IsDue(new ManagedCertificate { Enabled = false }, now));
        Assert.True(RenewalPolicy.IsDue(new ManagedCertificate { CurrentVersion = fresh.CurrentVersion, ForceRenewal = true }, now));
    }

    [Fact]
    public void Backoff_grows_and_is_capped()
    {
        Assert.Equal(TimeSpan.FromMinutes(5), RenewalPolicy.Backoff(1, 12));
        Assert.Equal(TimeSpan.FromMinutes(20), RenewalPolicy.Backoff(3, 12));
        Assert.Equal(TimeSpan.FromHours(12), RenewalPolicy.Backoff(50, 12));
    }

    [Theory]
    [InlineData("WWW.Example.com.", true, "www.example.com")]
    [InlineData("*.example.com", true, "*.example.com")]
    public void Dns_names_are_normalized(string input, bool wildcard, string expected)
        => Assert.Equal(expected, Names.NormalizeDnsName(input, wildcard));

    [Theory]
    [InlineData("*.example.com", false)]
    [InlineData("exa mple.com", true)]
    [InlineData("example", true)]
    [InlineData("a.*.example.com", true)]
    [InlineData("-bad.example.com", true)]
    public void Invalid_dns_names_are_rejected(string input, bool wildcard)
        => Assert.Throws<ArgumentException>(() => Names.NormalizeDnsName(input, wildcard));
}
