namespace EasyCert.Agent.Installers;

/// <summary>
/// Writes a PKCS#12 keystore (Tomcat 8.5+, certificateKeystoreType="PKCS12") or PEM files
/// (certificateFile / certificateKeyFile / certificateChainFile). Restart Tomcat with a command after.
/// </summary>
public sealed class TomcatInstaller : IInstaller
{
    public static readonly string[] Formats = ["Pkcs12", "Pem"];

    public string Type => TargetTypes.Tomcat;

    public IEnumerable<string> Validate(string label, TargetOptions target)
    {
        if (string.IsNullOrWhiteSpace(target.Directory) || !Path.IsPathFullyQualified(target.Directory))
        {
            yield return $"{label}: the folder must be a full path.";
        }

        var format = (target.Format ?? "Pkcs12").ToUpperInvariant();
        if (format is not ("PKCS12" or "PEM"))
        {
            yield return $"{label}: Format must be Pkcs12 or Pem.";
        }

        if (format == "PKCS12" && (string.IsNullOrWhiteSpace(target.PasswordFile) || !Path.IsPathFullyQualified(target.PasswordFile)))
        {
            yield return $"{label}: a password file (full path) is required: it holds the certificateKeystorePassword.";
        }
    }

    public Task<string> InstallAsync(InstallContext ctx, CancellationToken ct)
    {
        var a = ctx.Target;
        var guard = ctx.Guard;
        var dir = guard.Check(a.Directory!);
        var keyMode = FileWriter.ParseMode(a.KeyFileMode);
        if ((a.Format ?? "Pkcs12").Equals("Pem", StringComparison.OrdinalIgnoreCase))
        {
            FileWriter.Write(guard.Check(Path.Combine(dir, "cert.pem")), ctx.Bundle.LeafPem, FileWriter.PublicMode);
            FileWriter.Write(guard.Check(Path.Combine(dir, "chain.pem")), ctx.Bundle.ChainPem, FileWriter.PublicMode);
            FileWriter.Write(guard.Check(Path.Combine(dir, "privkey.pem")), ctx.Bundle.PrivateKeyPem, keyMode);
            return Task.FromResult($"wrote cert.pem, chain.pem, privkey.pem to {dir}");
        }

        var name = (string.IsNullOrWhiteSpace(a.FileName) ? "keystore" : Path.GetFileName(a.FileName)) + ".p12";
        var password = FileWriter.ReadOrCreatePassword(a.PasswordFile!, guard);
        FileWriter.Write(guard.Check(Path.Combine(dir, name)), ctx.Bundle.ToPkcs12(password, a.LegacyPkcs12), keyMode);
        return Task.FromResult($"wrote the PKCS#12 keystore {Path.Combine(dir, name)}");
    }
}
