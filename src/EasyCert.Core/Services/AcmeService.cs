using System.Security.Cryptography.X509Certificates;
using EasyCert.Acme;
using EasyCert.Core.Data;
using EasyCert.Core.Security;
using EasyCert.Crypto;
using Microsoft.Extensions.Options;

namespace EasyCert.Core.Services;

/// <summary>Talks to ACME CAs on behalf of a <see cref="CaAccount"/>.</summary>
public sealed class AcmeService(
    IHttpClientFactory httpFactory,
    SecretProtector protector,
    KeyAlgorithms algorithms,
    IServiceProvider services,
    IOptions<CoreOptions> options,
    ILoggerFactory loggerFactory)
{
    public const string HttpClientName = "acme";

    /// <summary>Creates (or finds) the ACME account for a new <see cref="CaAccount"/> and stores its key.</summary>
    public async Task RegisterAsync(CaAccount account, string? eabHmacKey, CancellationToken ct)
    {
        var alg = algorithms.Get(string.IsNullOrWhiteSpace(account.KeyAlgorithm) ? KeyAlgorithms.DefaultId : account.KeyAlgorithm);
        account.KeyAlgorithm = alg.Id;
        using var key = AccountKey.Generate(alg);
        var client = new AcmeClient(httpFactory.CreateClient(HttpClientName), new Uri(account.DirectoryUrl), key, logger: loggerFactory.CreateLogger<AcmeClient>());
        var eab = string.IsNullOrWhiteSpace(account.EabKeyId) || string.IsNullOrWhiteSpace(eabHmacKey)
            ? null
            : new ExternalAccountBinding(account.EabKeyId.Trim(), eabHmacKey.Trim());
        var url = await client.RegisterAccountAsync(string.IsNullOrWhiteSpace(account.Email) ? [] : [account.Email], termsOfServiceAgreed: true, eab, ct);
        account.AccountUrl = url.ToString();
        account.AccountKeyProtected = protector.Protect(key.ExportPem());
        if (eab is not null)
        {
            account.EabHmacKeyProtected = protector.Protect(eab.HmacKey);
        }
    }

    /// <summary>Changes the contact address of the account at the CA.</summary>
    public async Task UpdateContactAsync(CaAccount account, string? email, CancellationToken ct)
    {
        using var key = AccountKey.FromPem(account.KeyAlgorithm, protector.Unprotect(account.AccountKeyProtected));
        var client = await ClientForAsync(account, key, ct);
        await client.UpdateContactAsync(email is null ? [] : [email], ct);
        account.Email = email;
    }

    /// <summary>Runs an ACME order for the certificate and returns the new version (not yet saved).</summary>
    public async Task<CertificateVersion> IssueAsync(ManagedCertificate cert, CaAccount account, CancellationToken ct)
    {
        using var key = AccountKey.FromPem(account.KeyAlgorithm, protector.Unprotect(account.AccountKeyProtected));
        var client = await ClientForAsync(account, key, ct);

        var solver = services.GetRequiredService<AcmeDnsSolver>();
        var issuer = new CertificateIssuer(client, solver, loggerFactory.CreateLogger<CertificateIssuer>())
        {
            PropagationDelay = TimeSpan.FromSeconds(options.Value.AcmeDns.PropagationSeconds),
        };
        var issued = await issuer.IssueAsync(cert.DnsNames, algorithms.Get(cert.KeyAlgorithm), ct);
        return ToVersion(cert, issued.FullChainPem, issued.PrivateKeyPem);
    }

    /// <summary>A client for an existing account; finds the account URL again if it was lost.</summary>
    private async Task<AcmeClient> ClientForAsync(CaAccount account, AccountKey key, CancellationToken ct)
    {
        var client = new AcmeClient(
            httpFactory.CreateClient(HttpClientName),
            new Uri(account.DirectoryUrl),
            key,
            account.AccountUrl is null ? null : new Uri(account.AccountUrl),
            loggerFactory.CreateLogger<AcmeClient>());

        if (account.AccountUrl is null)
        {
            // Account URL lost (e.g. restored backup): newAccount with the same key returns the existing account.
            var eab = account.EabKeyId is not null && account.EabHmacKeyProtected is not null
                ? new ExternalAccountBinding(account.EabKeyId, protector.Unprotect(account.EabHmacKeyProtected))
                : null;
            account.AccountUrl = (await client.RegisterAccountAsync(account.Email is null ? [] : [account.Email], true, eab, ct)).ToString();
        }

        return client;
    }

    public CertificateVersion ToVersion(ManagedCertificate cert, string fullChainPem, string privateKeyPem)
    {
        using var bundle = CertificateBundle.FromPem(fullChainPem, privateKeyPem);
        return new CertificateVersion
        {
            CertificateId = cert.Id,
            Thumbprint = bundle.Leaf.Thumbprint,
            Serial = bundle.Leaf.SerialNumber,
            Issuer = bundle.Leaf.GetNameInfo(X509NameType.SimpleName, forIssuer: true),
            NotBefore = new DateTimeOffset(bundle.Leaf.NotBefore.ToUniversalTime()),
            NotAfter = new DateTimeOffset(bundle.Leaf.NotAfter.ToUniversalTime()),
            FullChainPem = bundle.FullChainPem,
            PrivateKeyProtected = protector.Protect(bundle.PrivateKeyPem),
        };
    }
}
