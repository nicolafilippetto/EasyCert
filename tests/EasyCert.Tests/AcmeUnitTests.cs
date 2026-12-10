using System.Security.Cryptography;
using System.Buffers.Text;
using EasyCert.Acme;
using EasyCert.Crypto;

namespace EasyCert.Tests;

public class AcmeUnitTests
{
    [Fact]
    public void Jwk_thumbprint_matches_rfc7638_example()
    {
        // RFC 7638 section 3.1 example key.
        const string n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
        const string e = "AQAB";
        var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters { Modulus = Base64Url.DecodeFromChars(n), Exponent = Base64Url.DecodeFromChars(e) });
        using var key = new AccountKey(RsaKeyAlgorithm.Rsa2048, rsa);
        Assert.Equal("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", key.Thumbprint());
    }

    [Fact]
    public void Account_key_roundtrips_through_pem()
    {
        using var key = AccountKey.Generate();
        using var again = AccountKey.FromPem(key.Algorithm.Id, key.ExportPem());
        Assert.Equal(key.Thumbprint(), again.Thumbprint());
    }

    [Theory]
    [InlineData("example.com", "_acme-challenge.example.com")]
    [InlineData("*.example.com", "_acme-challenge.example.com")]
    [InlineData("www.example.com.", "_acme-challenge.www.example.com")]
    public void Challenge_name_strips_wildcard(string domain, string expected)
        => Assert.Equal(expected, DnsDelegationChecker.ChallengeName(domain));
}
