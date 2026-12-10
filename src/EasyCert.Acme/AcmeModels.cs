using System.Text.Json.Serialization;

namespace EasyCert.Acme;

public sealed class AcmeDirectory
{
    public Uri NewNonce { get; set; } = default!;
    public Uri NewAccount { get; set; } = default!;
    public Uri NewOrder { get; set; } = default!;
    public Uri? RevokeCert { get; set; }
    public Uri? KeyChange { get; set; }
    public Uri? RenewalInfo { get; set; }
    public AcmeDirectoryMeta? Meta { get; set; }
}

public sealed class AcmeDirectoryMeta
{
    public Uri? TermsOfService { get; set; }
    public Uri? Website { get; set; }
    public bool ExternalAccountRequired { get; set; }
}

public sealed class AcmeIdentifier
{
    public string Type { get; set; } = "dns";
    public string Value { get; set; } = "";
}

public sealed class AcmeAccountResource
{
    public string Status { get; set; } = "";
    public List<string>? Contact { get; set; }
    public Uri? Orders { get; set; }
}

public sealed class AcmeOrder
{
    [JsonIgnore]
    public Uri Location { get; set; } = default!;
    public string Status { get; set; } = "";
    public DateTimeOffset? Expires { get; set; }
    public List<AcmeIdentifier> Identifiers { get; set; } = [];
    public List<Uri> Authorizations { get; set; } = [];
    public Uri Finalize { get; set; } = default!;
    public Uri? Certificate { get; set; }
    public AcmeProblem? Error { get; set; }
}

public sealed class AcmeAuthorization
{
    public AcmeIdentifier Identifier { get; set; } = new();
    public string Status { get; set; } = "";
    public DateTimeOffset? Expires { get; set; }
    public List<AcmeChallenge> Challenges { get; set; } = [];
    public bool Wildcard { get; set; }
}

public sealed class AcmeChallenge
{
    public string Type { get; set; } = "";
    public Uri Url { get; set; } = default!;
    public string Status { get; set; } = "";
    public string? Token { get; set; }
    public AcmeProblem? Error { get; set; }
}

public sealed class AcmeProblem
{
    public string? Type { get; set; }
    public string? Detail { get; set; }
    public int? Status { get; set; }
    public List<AcmeProblem>? Subproblems { get; set; }

    public override string ToString()
    {
        var text = $"{Type}: {Detail}";
        if (Subproblems is { Count: > 0 })
        {
            text += " [" + string.Join("; ", Subproblems.Select(s => s.ToString())) + "]";
        }

        return text;
    }
}

/// <summary>External Account Binding credentials (required by DigiCert, Sectigo, ZeroSSL, ...).</summary>
/// <param name="KeyId">The EAB key identifier given by the CA.</param>
/// <param name="HmacKey">The base64url encoded HMAC key given by the CA.</param>
public sealed record ExternalAccountBinding(string KeyId, string HmacKey);
