using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using EasyCert.Contracts;
using Microsoft.Extensions.Options;

namespace EasyCert.Core.Agents;

/// <summary>
/// The agent packages bundled with the core (release images contain them, in AgentUpdatesDirectory):
/// easycert-agent-&lt;runtime&gt;[.exe]. They are handed out by the portal (Windows installer download)
/// and by the one-line Linux installation, and used for signed self-updates.
/// </summary>
public sealed partial class AgentPackages(IOptions<CoreOptions> options)
{
    private readonly ConcurrentDictionary<string, (DateTime Modified, long Size, string Sha256)> _hashes = new();

    [GeneratedRegex("^easycert-agent-(?<rid>(win|linux)-(x64|arm64))(\\.exe)?$")]
    private static partial Regex PackageName();

    public string? Directory => options.Value.AgentUpdatesDirectory;

    public IReadOnlyList<AgentPackageDto> List()
    {
        if (Directory is null || !System.IO.Directory.Exists(Directory))
        {
            return [];
        }

        var version = ManifestVersion();
        return System.IO.Directory.EnumerateFiles(Directory)
            .Select(path => (path, match: PackageName().Match(Path.GetFileName(path))))
            .Where(x => x.match.Success)
            .Select(x => new AgentPackageDto(Path.GetFileName(x.path), x.match.Groups["rid"].Value, new FileInfo(x.path).Length, Sha256(x.path), version))
            .OrderBy(p => p.Runtime, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>Full path of a package, or null when the name is not a package that exists.</summary>
    public string? Find(string fileName)
    {
        if (Directory is null || !PackageName().IsMatch(fileName))
        {
            return null;
        }

        var path = Path.Combine(Directory, fileName);
        return File.Exists(path) ? path : null;
    }

    private string Sha256(string path)
    {
        var info = new FileInfo(path);
        if (_hashes.TryGetValue(path, out var cached) && cached.Modified == info.LastWriteTimeUtc && cached.Size == info.Length)
        {
            return cached.Sha256;
        }

        using var stream = File.OpenRead(path);
        var hash = Convert.ToHexStringLower(SHA256.HashData(stream));
        _hashes[path] = (info.LastWriteTimeUtc, info.Length, hash);
        return hash;
    }

    private string? ManifestVersion()
    {
        var path = Path.Combine(Directory!, "manifest.json");
        if (!File.Exists(path))
        {
            return null;
        }

        try
        {
            var envelope = JsonSerializer.Deserialize<AgentUpdateManifestEnvelope>(File.ReadAllText(path), AgentApi.Json);
            return envelope is null ? null : JsonSerializer.Deserialize<AgentUpdateManifest>(Convert.FromBase64String(envelope.Manifest), AgentApi.Json)?.Version;
        }
        catch (Exception ex) when (ex is JsonException or FormatException)
        {
            return null;
        }
    }
}
