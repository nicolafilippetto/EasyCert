namespace EasyCert.Agent.Installers;

/// <summary>
/// Writes a PKCS#12 keystore (Tomcat 8.5+, certificateKeystoreType="PKCS12") or PEM files
/// (certificateFile / certificateKeyFile / certificateChainFile). Restart Tomcat with PostCommand.
/// </summary>
public sealed class TomcatInstaller(PathGuard guard) : IInstaller
{
    public string Type => "Tomcat";

    public IEnumerable<string> Validate(string actionName, ActionOptions action)
    {
        if (string.IsNullOrWhiteSpace(action.Directory))
        {
            yield return $"Action {actionName}: Directory is required.";
        }
        else if (!guard.IsAllowed(action.Directory))
        {
            yield return $"Action {actionName}: {action.Directory} is not inside AllowedPaths.";
        }

        var format = (action.Format ?? "Pkcs12").ToUpperInvariant();
        if (format is not ("PKCS12" or "PEM"))
        {
            yield return $"Action {actionName}: Format must be Pkcs12 or Pem.";
        }

        if (format == "PKCS12" && string.IsNullOrWhiteSpace(action.PasswordFile))
        {
            yield return $"Action {actionName}: PasswordFile is required (it is the certificateKeystorePassword).";
        }
    }

    public Task<string> InstallAsync(InstallContext ctx, CancellationToken ct)
    {
        var a = ctx.Action;
        var dir = guard.Check(a.Directory!);
        var keyMode = FileWriter.ParseMode(a.KeyFileMode);
        if ((a.Format ?? "Pkcs12").Equals("Pem", StringComparison.OrdinalIgnoreCase))
        {
            FileWriter.Write(guard.Check(Path.Combine(dir, "cert.pem")), ctx.Bundle.LeafPem, FileWriter.PublicMode);
            FileWriter.Write(guard.Check(Path.Combine(dir, "chain.pem")), ctx.Bundle.ChainPem, FileWriter.PublicMode);
            FileWriter.Write(guard.Check(Path.Combine(dir, "privkey.pem")), ctx.Bundle.PrivateKeyPem, keyMode);
            return Task.FromResult($"Wrote cert.pem, chain.pem, privkey.pem to {dir}");
        }

        var name = (string.IsNullOrWhiteSpace(a.FileName) ? "keystore" : Path.GetFileName(a.FileName)) + ".p12";
        var password = FileWriter.ReadOrCreatePassword(a.PasswordFile!, guard);
        FileWriter.Write(guard.Check(Path.Combine(dir, name)), ctx.Bundle.ToPkcs12(password, a.LegacyPkcs12), keyMode);
        return Task.FromResult($"Wrote PKCS#12 keystore {Path.Combine(dir, name)}");
    }
}
