namespace EasyCert.Agent.Installers;

/// <summary>Writes the certificate into a folder as PEM files, a PFX, DER, or all of them.</summary>
public sealed class FolderInstaller : IInstaller
{
    public static readonly string[] Formats = ["Pem", "Pfx", "Der", "All"];

    public string Type => TargetTypes.Folder;

    public IEnumerable<string> Validate(string label, TargetOptions target)
    {
        if (string.IsNullOrWhiteSpace(target.Directory) || !Path.IsPathFullyQualified(target.Directory))
        {
            yield return $"{label}: the folder must be a full path.";
        }

        var format = (target.Format ?? "Pem").ToUpperInvariant();
        if (format is not ("PEM" or "PFX" or "DER" or "ALL"))
        {
            yield return $"{label}: Format must be Pem, Pfx, Der or All.";
        }

        if (format is "PFX" or "ALL" && string.IsNullOrWhiteSpace(target.PasswordFile))
        {
            yield return $"{label}: a password file is required for the Pfx format.";
        }
        else if (!string.IsNullOrWhiteSpace(target.PasswordFile) && !Path.IsPathFullyQualified(target.PasswordFile))
        {
            yield return $"{label}: the password file must be a full path.";
        }
    }

    public Task<string> InstallAsync(InstallContext ctx, CancellationToken ct)
    {
        var a = ctx.Target;
        var guard = ctx.Guard;
        var dir = guard.Check(a.Directory!);
        var format = (a.Format ?? "Pem").ToUpperInvariant();
        var keyMode = FileWriter.ParseMode(a.KeyFileMode);
        var name = string.IsNullOrWhiteSpace(a.FileName) ? "certificate" : Path.GetFileName(a.FileName);
        var written = new List<string>();

        void Put(string file, byte[] data, UnixFileMode mode)
        {
            var path = guard.Check(Path.Combine(dir, file));
            FileWriter.Write(path, data, mode);
            written.Add(file);
        }

        static byte[] Utf8(string s) => System.Text.Encoding.UTF8.GetBytes(s);

        if (format is "PEM" or "ALL")
        {
            Put("cert.pem", Utf8(ctx.Bundle.LeafPem), FileWriter.PublicMode);
            Put("chain.pem", Utf8(ctx.Bundle.ChainPem), FileWriter.PublicMode);
            Put("fullchain.pem", Utf8(ctx.Bundle.FullChainPem), FileWriter.PublicMode);
            Put("privkey.pem", Utf8(ctx.Bundle.PrivateKeyPem), keyMode);
        }

        if (format is "PFX" or "ALL")
        {
            var password = FileWriter.ReadOrCreatePassword(a.PasswordFile!, guard);
            Put(name + ".pfx", ctx.Bundle.ToPkcs12(password, a.LegacyPkcs12), keyMode);
        }

        if (format is "DER" or "ALL")
        {
            Put(name + ".der", ctx.Bundle.LeafDer, FileWriter.PublicMode);
        }

        return Task.FromResult($"wrote {string.Join(", ", written)} to {dir}");
    }
}
