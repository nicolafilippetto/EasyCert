using Microsoft.AspNetCore.DataProtection;

namespace EasyCert.Core.Security;

/// <summary>Encrypts secrets (private keys, EAB keys, acme-dns passwords) before they reach SQLite.</summary>
public sealed class SecretProtector(IDataProtectionProvider provider)
{
    private readonly IDataProtector _protector = provider.CreateProtector("EasyCert.Core.Secrets.v1");

    public string Protect(string plaintext) => _protector.Protect(plaintext);

    public string Unprotect(string protectedText) => _protector.Unprotect(protectedText);
}
