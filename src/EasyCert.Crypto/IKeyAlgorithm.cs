using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace EasyCert.Crypto;

/// <summary>
/// A key algorithm profile. Every place in EasyCert that creates keys, CSRs or signatures goes
/// through this abstraction, so a new algorithm (for example a post-quantum signature scheme once
/// public CAs accept it) is added by registering one more implementation, not by rewriting callers.
/// </summary>
public interface IKeyAlgorithm
{
    /// <summary>Stable identifier stored in the database, e.g. <c>ecdsa-p384</c>.</summary>
    string Id { get; }

    /// <summary>Human readable name shown in the portal.</summary>
    string DisplayName { get; }

    /// <summary>JWS algorithm name used when this key signs ACME requests (RFC 7518), or null if it cannot.</summary>
    string? JwsAlgorithm { get; }

    AsymmetricAlgorithm Generate();

    /// <summary>Imports a PKCS#8 PEM private key of this algorithm.</summary>
    AsymmetricAlgorithm ImportPem(string pem);

    CertificateRequest CreateRequest(X500DistinguishedName subject, AsymmetricAlgorithm key);

    /// <summary>Signs data for JWS (IEEE P1363 format for ECDSA).</summary>
    byte[] SignJws(AsymmetricAlgorithm key, ReadOnlySpan<byte> data);

    /// <summary>Returns the public JWK members in lexicographic order (RFC 7638 thumbprint input).</summary>
    SortedDictionary<string, string> PublicJwk(AsymmetricAlgorithm key);

    X509Certificate2 AttachPrivateKey(X509Certificate2 certificate, AsymmetricAlgorithm key);
}
