using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using EasyCert.Contracts;

namespace EasyCert.Agent;

/// <summary>
/// Self-update with signed packages. The manifest is signed in the release pipeline with a key whose
/// public half is compiled into the agent; the core only relays files. Package hashes come from the
/// signed manifest, so neither the core nor the network can substitute a binary.
/// </summary>
public sealed class Updater(ILogger<Updater> logger)
{
    private readonly IReadOnlyList<ECDsa> _trustedKeys = LoadTrustedKeys();

    public static IReadOnlyList<ECDsa> LoadTrustedKeys(string? pemText = null)
    {
        if (pemText is null)
        {
            using var stream = typeof(Updater).Assembly.GetManifestResourceStream("update-signing-keys.pem");
            pemText = stream is null ? "" : new StreamReader(stream).ReadToEnd();
        }

        var keys = new List<ECDsa>();
        var text = pemText.AsSpan();
        while (PemEncoding.TryFind(text, out var fields))
        {
            if (text[fields.Label].SequenceEqual("PUBLIC KEY"))
            {
                var key = ECDsa.Create();
                key.ImportSubjectPublicKeyInfo(Convert.FromBase64String(text[fields.Base64Data].ToString()), out _);
                keys.Add(key);
            }

            text = text[fields.Location.End..];
        }

        return keys;
    }

    /// <summary>Verifies an envelope and returns its manifest, or throws.</summary>
    public static AgentUpdateManifest VerifyManifest(AgentUpdateManifestEnvelope envelope, IReadOnlyList<ECDsa> trustedKeys)
    {
        if (trustedKeys.Count == 0)
        {
            throw new CryptographicException("No update signing key is built into this agent; self-update is disabled.");
        }

        var manifestBytes = Convert.FromBase64String(envelope.Manifest);
        var signature = Convert.FromBase64String(envelope.Signature);
        var valid = trustedKeys.Any(k =>
            k.VerifyData(manifestBytes, signature, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence) ||
            k.VerifyData(manifestBytes, signature, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        if (!valid)
        {
            throw new CryptographicException("The update manifest signature is not valid.");
        }

        return JsonSerializer.Deserialize<AgentUpdateManifest>(manifestBytes, AgentApi.Json)
            ?? throw new CryptographicException("Empty update manifest.");
    }

    public async Task TryUpdateAsync(ServerConnection server, AgentUpdateInfo offer, CancellationToken ct)
    {
        try
        {
            var envelope = await server.GetAsync<AgentUpdateManifestEnvelope>(AgentApi.UpdateManifest, ct);
            var manifest = VerifyManifest(envelope, _trustedKeys);
            if (!Version.TryParse(manifest.Version, out var latest) || latest <= Version.Parse(AgentInfo.Version))
            {
                return; // Never downgrade, even if asked to.
            }

            var package = manifest.Packages.FirstOrDefault(p => p.Runtime == AgentInfo.RuntimeId)
                ?? throw new InvalidOperationException($"The update has no package for {AgentInfo.RuntimeId}.");
            var bytes = await server.GetBytesAsync(string.Format(System.Globalization.CultureInfo.InvariantCulture, AgentApi.UpdatePackage, Uri.EscapeDataString(package.FileName)), ct);
            if (bytes.LongLength != package.Size || !Convert.ToHexStringLower(SHA256.HashData(bytes)).Equals(package.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new CryptographicException("The downloaded update does not match the signed manifest.");
            }

            Apply(bytes, manifest.Version);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Self-update to {Version} skipped", offer.Version);
        }
    }

    private void Apply(byte[] bytes, string version)
    {
        var current = Environment.ProcessPath ?? throw new InvalidOperationException("Unknown executable path.");
        var dir = Path.GetDirectoryName(current)!;
        var staged = Path.Combine(dir, Path.GetFileNameWithoutExtension(current) + ".new" + Path.GetExtension(current));
        Installers.FileWriter.Write(staged, bytes, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        logger.LogInformation("Applying update {Version}", version);

        if (OperatingSystem.IsWindows())
        {
            // A running .exe cannot be replaced: the new binary swaps itself in and restarts the service.
            Process.Start(new ProcessStartInfo(staged)
            {
                ArgumentList = { "apply-update", "--target", current, "--pid", Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture) },
                UseShellExecute = false,
                CreateNoWindow = true,
            });
        }
        else
        {
            // On Linux the file can be replaced in place; systemd (Restart=always) starts the new version.
            File.Move(staged, current, overwrite: true);
        }

        Environment.Exit(3);
    }

    /// <summary>"apply-update" command, run from the staged binary on Windows.</summary>
    public static int ApplyStaged(string target, int parentPid)
    {
        try
        {
            using var parent = Process.GetProcessById(parentPid);
            parent.WaitForExit(60_000);
        }
        catch (ArgumentException)
        {
            // Already gone.
        }

        var self = Environment.ProcessPath!;
        for (var i = 0; i < 30; i++)
        {
            try
            {
                File.Copy(self, target, overwrite: true);
                break;
            }
            catch (IOException) when (i < 29)
            {
                Thread.Sleep(1000);
            }
        }

        var sc = Path.Combine(Environment.SystemDirectory, "sc.exe");
        using var start = Process.Start(new ProcessStartInfo(sc) { ArgumentList = { "start", "EasyCertAgent" }, UseShellExecute = false, CreateNoWindow = true });
        start?.WaitForExit(30_000);
        return 0;
    }
}
