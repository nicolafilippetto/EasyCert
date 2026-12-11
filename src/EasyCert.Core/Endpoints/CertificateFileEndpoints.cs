using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using EasyCert.Contracts;
using EasyCert.Core.Data;
using EasyCert.Core.Security;
using EasyCert.Core.Services;
using EasyCert.Crypto;
using Microsoft.EntityFrameworkCore;

namespace EasyCert.Core.Endpoints;

/// <summary>
/// Certificates obtained elsewhere (uploaded, then replaced by uploading the next one), export of the
/// current version, and "install now". Same admin API, filter and authentication as <see cref="AdminEndpoints"/>.
/// </summary>
public static class CertificateFileEndpoints
{
    public static void MapCertificateFiles(this RouteGroupBuilder api)
    {
        // What an upload contains, before it is saved; with ?replacing={id}, compared with that certificate.
        api.MapPost("/certificates/upload/preview", async (UploadCertificateRequest req, Guid? replacing, CoreDbContext db, CancellationToken ct) =>
        {
            using var imported = Import(req);
            List<string>? currentNames = null;
            if (replacing is { } id)
            {
                var cert = await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.Id == id, ct);
                if (cert is null)
                {
                    return Results.NotFound();
                }

                currentNames = cert.DnsNames;
            }

            return Results.Ok(Preview(imported, currentNames));
        });

        api.MapPost("/certificates/upload", async (UploadCertificateRequest req, HttpContext http, CoreDbContext db, SecretProtector protector, Audit audit, CancellationToken ct) =>
        {
            using var imported = Import(req);
            var name = string.IsNullOrWhiteSpace(req.Name) ? SuggestedName(imported.DnsNames) : req.Name.Trim();
            if (!System.Text.RegularExpressions.Regex.IsMatch(name, "^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$"))
            {
                return AdminEndpoints.Bad("Choose a name of letters, digits, dots, dashes and underscores (at most 63).");
            }

            if (await db.Certificates.AnyAsync(c => c.Name == name, ct))
            {
                return AdminEndpoints.Bad("A certificate with this name already exists: choose another name, or open it and use Replace.");
            }

            var actor = AdminEndpoints.Actor(http);
            var cert = new ManagedCertificate
            {
                Name = name,
                DnsNames = [.. imported.DnsNames],
                Source = CertificateSource.Manual,
                KeyAlgorithm = KeyAlgorithms.Default.Detect(imported.Bundle.PrivateKey).Id,
                Status = CertificateStatus.Valid,
            };
            var version = NewVersion(cert, imported.Bundle, protector, actor);
            db.Certificates.Add(cert);
            db.CertificateVersions.Add(version);
            await db.SaveChangesAsync(ct);
            cert.CurrentVersionId = version.Id;
            audit.Record(actor, "certificate.uploaded", cert.Name, $"{string.Join(", ", cert.DnsNames)}; issuer {version.Issuer}, thumbprint {version.Thumbprint}, expires {version.NotAfter:yyyy-MM-dd}");
            await db.SaveChangesAsync(ct);
            cert.CurrentVersion = version;
            return Results.Ok(cert.ToDto());
        });

        // A new version for the same certificate (same id, same grants): from another CA, renewed by hand, or
        // to replace an ACME certificate. Every server it is granted to installs it.
        api.MapPost("/certificates/{id:guid}/replace", async (Guid id, UploadCertificateRequest req, HttpContext http, CoreDbContext db, SecretProtector protector, Audit audit, AlertService alerts, CancellationToken ct) =>
        {
            var cert = await db.Certificates.Include(c => c.CurrentVersion).Include(c => c.CaAccount).Include(c => c.Deployments).FirstOrDefaultAsync(c => c.Id == id, ct);
            if (cert is null)
            {
                return Results.NotFound();
            }

            using var imported = Import(req);
            if (cert.CurrentVersion is { } current && string.Equals(current.Thumbprint, imported.Bundle.ThumbprintSha1, StringComparison.OrdinalIgnoreCase))
            {
                return AdminEndpoints.Bad("This is already the current version of the certificate.");
            }

            if (NamesDiffer(cert.DnsNames, imported.DnsNames) && !req.AcceptNameChange)
            {
                return Results.Conflict(new ApiError(
                    $"The DNS names change from {string.Join(", ", cert.DnsNames)} to {string.Join(", ", imported.DnsNames)}. Confirm to replace anyway."));
            }

            var actor = AdminEndpoints.Actor(http);
            var previous = cert.Source;
            var version = NewVersion(cert, imported.Bundle, protector, actor);
            db.CertificateVersions.Add(version);
            cert.CurrentVersionId = version.Id;
            cert.CurrentVersion = version;
            cert.DnsNames = [.. imported.DnsNames];
            cert.Source = CertificateSource.Manual;
            cert.KeyAlgorithm = KeyAlgorithms.Default.Detect(imported.Bundle.PrivateKey).Id;
            cert.Enabled = true;
            cert.Status = CertificateStatus.Valid;
            cert.LastError = null;
            cert.ConsecutiveFailures = 0;
            cert.ForceRenewal = false;
            cert.NextAttemptAt = null;
            audit.Record(actor, "certificate.replaced", cert.Name,
                $"issuer {version.Issuer}, thumbprint {version.Thumbprint}, expires {version.NotAfter:yyyy-MM-dd}"
                + (previous == CertificateSource.Acme ? "; no longer renewed through ACME" : ""));
            await db.SaveChangesAsync(ct);
            await alerts.ClearAsync($"renewal-failed:{cert.Id}", ct);
            return Results.Ok(cert.ToDto());
        });

        // An uploaded certificate goes (back) to ACME: the next version is issued at once and renewed from then on.
        api.MapPost("/certificates/{id:guid}/use-acme", async (Guid id, UseAcmeRequest req, HttpContext http, CoreDbContext db, KeyAlgorithms algorithms, Audit audit, RenewalWorker worker, CancellationToken ct) =>
        {
            var cert = await db.Certificates.Include(c => c.CurrentVersion).Include(c => c.CaAccount).Include(c => c.Deployments).FirstOrDefaultAsync(c => c.Id == id, ct);
            if (cert is null)
            {
                return Results.NotFound();
            }

            if (cert.Source == CertificateSource.Acme)
            {
                return AdminEndpoints.Bad("This certificate is already issued through ACME.");
            }

            var account = await db.CaAccounts.FindAsync([req.CaAccountId], ct);
            if (account is null)
            {
                return AdminEndpoints.Bad("Unknown CA account.");
            }

            var alg = req.KeyAlgorithm ?? KeyAlgorithms.DefaultId;
            if (!algorithms.TryGet(alg, out _))
            {
                return AdminEndpoints.Bad($"Unknown key algorithm {alg}.");
            }

            var names = cert.DnsNames.Select(n => Names.NormalizeDnsName(n, allowWildcard: true)).Distinct().ToList();
            var known = await db.Domains.Select(d => d.Name).ToListAsync(ct);
            var missing = names.Select(Names.BaseName).Where(n => !known.Contains(n)).Distinct().ToList();
            if (missing.Count > 0)
            {
                return AdminEndpoints.Bad($"Add these domains on the Domains page first: {string.Join(", ", missing)}.");
            }

            cert.Source = CertificateSource.Acme;
            cert.CaAccountId = account.Id;
            cert.CaAccount = account;
            cert.KeyAlgorithm = alg;
            cert.DnsNames = names;
            cert.Enabled = true;
            cert.ForceRenewal = true;
            cert.NextAttemptAt = null;
            cert.ConsecutiveFailures = 0;
            audit.Record(AdminEndpoints.Actor(http), "certificate.acme-enabled", cert.Name, $"CA account {account.Name}; a new version is requested now");
            await db.SaveChangesAsync(ct);
            worker.Wake();
            return Results.Ok(cert.ToDto());
        });

        // Export of the current version. The portal allows it to administrators only; every export is audited.
        api.MapPost("/certificates/{id:guid}/export", async (Guid id, ExportCertificateRequest req, HttpContext http, CoreDbContext db, SecretProtector protector, Audit audit, CancellationToken ct) =>
        {
            var cert = await db.Certificates.Include(c => c.CurrentVersion).AsNoTracking().FirstOrDefaultAsync(c => c.Id == id, ct);
            if (cert?.CurrentVersion is not { } v)
            {
                return cert is null ? Results.NotFound() : AdminEndpoints.Bad("The certificate has not been issued yet.");
            }

            var fileName = SafeFileName(cert.Name);
            ExportedFile file;
            string what;
            switch (req.Format?.ToLowerInvariant())
            {
                case "pfx":
                    if (req.Password is not { Length: >= 8 })
                    {
                        return AdminEndpoints.Bad("Choose a password of at least 8 characters to protect the PFX file.");
                    }

                    using (var bundle = CertificateBundle.FromPem(v.FullChainPem, protector.Unprotect(v.PrivateKeyProtected)))
                    {
                        file = new ExportedFile(fileName + ".pfx", "application/x-pkcs12", Convert.ToBase64String(bundle.ToPkcs12(req.Password, req.Legacy, cert.Name)));
                    }

                    what = req.Legacy ? "PFX (with private key, 3DES)" : "PFX (with private key)";
                    break;

                case "pem":
                    using (var bundle = CertificateBundle.FromPem(v.FullChainPem, protector.Unprotect(v.PrivateKeyProtected)))
                    {
                        file = new ExportedFile(fileName + ".zip", "application/zip", Convert.ToBase64String(Zip(
                            (fileName + ".crt", bundle.LeafPem),
                            (fileName + ".chain.crt", bundle.ChainPem),
                            (fileName + ".fullchain.crt", bundle.FullChainPem),
                            (fileName + ".key", bundle.PrivateKeyPem))));
                    }

                    what = "PEM files (with private key)";
                    break;

                case "certificate":
                    file = new ExportedFile(fileName + ".fullchain.crt", "application/x-pem-file", Convert.ToBase64String(Encoding.ASCII.GetBytes(v.FullChainPem)));
                    what = "certificate and chain (no private key)";
                    break;

                default:
                    return AdminEndpoints.Bad("Unknown export format.");
            }

            audit.Record(AdminEndpoints.Actor(http), "certificate.exported", cert.Name, $"{what}, thumbprint {v.Thumbprint}");
            await db.SaveChangesAsync(ct);
            return Results.Ok(file);
        });

        // "Install now": the servers install the current version at their next contact, outside their window.
        api.MapPost("/certificates/{id:guid}/install-now", async (Guid id, HttpContext http, CoreDbContext db, Audit audit, CancellationToken ct) =>
        {
            var cert = await db.Certificates.Include(c => c.Deployments).FirstOrDefaultAsync(c => c.Id == id, ct);
            if (cert is null)
            {
                return Results.NotFound();
            }

            var actor = AdminEndpoints.Actor(http);
            foreach (var d in cert.Deployments)
            {
                d.InstallNowRequestedAt = DateTimeOffset.UtcNow;
                d.InstallNowRequestedBy = actor;
            }

            audit.Record(actor, "certificate.install-now", cert.Name, $"{cert.Deployments.Count} server(s)");
            await db.SaveChangesAsync(ct);
            return Results.Accepted();
        });

        api.MapPost("/deployments/{id:guid}/install-now", async (Guid id, HttpContext http, CoreDbContext db, Audit audit, CancellationToken ct) =>
        {
            var d = await db.Deployments.Include(x => x.Agent).Include(x => x.Certificate).FirstOrDefaultAsync(x => x.Id == id, ct);
            if (d is null)
            {
                return Results.NotFound();
            }

            var actor = AdminEndpoints.Actor(http);
            d.InstallNowRequestedAt = DateTimeOffset.UtcNow;
            d.InstallNowRequestedBy = actor;
            audit.Record(actor, "deployment.install-now", $"{d.Certificate?.Name} -> {d.Agent?.Name}");
            await db.SaveChangesAsync(ct);
            return Results.Accepted();
        });
    }

    private static ImportedCertificate Import(UploadCertificateRequest req)
    {
        try
        {
            return CertificateImporter.Import(
                new CertificateFiles(Decode(req.Pfx), req.PfxPassword, Decode(req.Certificate), Decode(req.PrivateKey), req.KeyPassword, Decode(req.Chain)),
                DateTimeOffset.UtcNow);
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException(ex.Message, ex);
        }
    }

    private static byte[]? Decode(string? base64)
    {
        if (string.IsNullOrEmpty(base64))
        {
            return null;
        }

        if (base64.Length > CertificateImporter.MaxFileBytes * 2)
        {
            throw new ArgumentException("A file is too large to be a certificate or a key.");
        }

        try
        {
            return Convert.FromBase64String(base64);
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("A file could not be read.", ex);
        }
    }

    private static UploadPreviewDto Preview(ImportedCertificate imported, IReadOnlyList<string>? currentNames)
    {
        var leaf = imported.Bundle.Leaf;
        return new UploadPreviewDto(
            SuggestedName(imported.DnsNames),
            imported.DnsNames,
            leaf.Subject,
            leaf.Issuer,
            new DateTimeOffset(leaf.NotBefore.ToUniversalTime()),
            new DateTimeOffset(leaf.NotAfter.ToUniversalTime()),
            leaf.Thumbprint,
            KeyAlgorithms.Default.Detect(imported.Bundle.PrivateKey).DisplayName,
            imported.Bundle.Chain.Count,
            imported.Warnings,
            currentNames is not null && NamesDiffer(currentNames, imported.DnsNames));
    }

    private static CertificateVersion NewVersion(ManagedCertificate cert, CertificateBundle bundle, SecretProtector protector, string actor) => new()
    {
        CertificateId = cert.Id,
        Thumbprint = bundle.Leaf.Thumbprint,
        Serial = bundle.Leaf.SerialNumber,
        Issuer = bundle.Leaf.GetNameInfo(X509NameType.SimpleName, forIssuer: true),
        NotBefore = new DateTimeOffset(bundle.Leaf.NotBefore.ToUniversalTime()),
        NotAfter = new DateTimeOffset(bundle.Leaf.NotAfter.ToUniversalTime()),
        FullChainPem = bundle.FullChainPem,
        PrivateKeyProtected = protector.Protect(bundle.PrivateKeyPem),
        Source = CertificateSource.Manual,
        UploadedBy = actor,
    };

    internal static bool NamesDiffer(IEnumerable<string> a, IEnumerable<string> b)
        => !new HashSet<string>(a, StringComparer.OrdinalIgnoreCase).SetEquals(b);

    /// <summary>A certificate name from its DNS names: "*.example.com" becomes "wildcard.example.com".</summary>
    internal static string SuggestedName(IReadOnlyList<string> names)
        => names.Count == 0 ? "certificate" : names[0].StartsWith("*.", StringComparison.Ordinal) ? "wildcard" + names[0][1..] : names[0];

    internal static string SafeFileName(string name)
    {
        var s = new string(name.Replace("*", "wildcard", StringComparison.Ordinal)
            .Select(ch => char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-' or '_' ? ch : '_').ToArray()).Trim('.');
        return s.Length == 0 ? "certificate" : s;
    }

    private static byte[] Zip(params (string Name, string Text)[] entries)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, text) in entries.Where(e => e.Text.Length > 0))
            {
                var entry = zip.CreateEntry(name, CompressionLevel.Optimal);
                using var w = new StreamWriter(entry.Open(), new UTF8Encoding(false));
                w.Write(text);
            }
        }

        return ms.ToArray();
    }
}
