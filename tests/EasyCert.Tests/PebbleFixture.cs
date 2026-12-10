using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace EasyCert.Tests;

/// <summary>
/// Starts Pebble (a test ACME CA from Let's Encrypt) and pebble-challtestsrv (a programmable DNS
/// server) for integration tests. Binaries are looked up in PEBBLE_BIN_DIR or PATH, and the Pebble
/// test certificates in PEBBLE_TEST_DIR. When they are missing the tests are skipped, unless
/// EASYCERT_REQUIRE_PEBBLE=1 (set in CI) which turns the skip into a failure.
/// </summary>
public sealed class PebbleFixture : IAsyncLifetime
{
    public const int DnsPort = 18053;
    public const int ChallSrvPort = 18055;
    public const int PebblePort = 14000;
    public const int PebbleEabPort = 14001;

    public static readonly (string Kid, string Key) EabCredentials = ("kid-1", "zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W");

    private readonly List<Process> _processes = [];
    private string? _workDir;

    public string? SkipReason { get; private set; }

    public Uri DirectoryUrl => new($"https://127.0.0.1:{PebblePort}/dir");

    public Uri EabDirectoryUrl => new($"https://127.0.0.1:{PebbleEabPort}/dir");

    public HttpClient ChallSrv { get; } = new(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{ChallSrvPort}/") };

    public X509Certificate2? PebbleRoot { get; private set; }

    public HttpClient CreateAcmeHttpClient()
    {
        var handler = new HttpClientHandler
        {
            UseProxy = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
            {
                if (cert is null || PebbleRoot is null)
                {
                    return false;
                }

                using var chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(PebbleRoot);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                return chain.Build(cert);
            },
        };
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("EasyCert-Tests/1.0");
        return client;
    }

    public void EnsureAvailable()
    {
        if (SkipReason is not null)
        {
            if (Environment.GetEnvironmentVariable("EASYCERT_REQUIRE_PEBBLE") == "1")
            {
                Assert.Fail(SkipReason);
            }

            Assert.Skip(SkipReason);
        }
    }

    public async ValueTask InitializeAsync()
    {
        var pebble = FindBinary("pebble");
        var challsrv = FindBinary("pebble-challtestsrv");
        var testDir = Environment.GetEnvironmentVariable("PEBBLE_TEST_DIR") ?? FindPebbleTestDir();
        if (pebble is null || challsrv is null || testDir is null)
        {
            SkipReason = "Pebble is not installed (set PEBBLE_BIN_DIR and PEBBLE_TEST_DIR).";
            return;
        }

        PebbleRoot = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(testDir, "certs", "pebble.minica.pem"));
        _workDir = Directory.CreateTempSubdirectory("easycert-pebble").FullName;

        Start(challsrv, $"-dnsserver 127.0.0.1:{DnsPort} -management 127.0.0.1:{ChallSrvPort} -http01 \"\" -https01 \"\" -tlsalpn01 \"\" -doh \"\"");
        Start(pebble, $"-config {WriteConfig(testDir, PebblePort, 15000, eab: false)} -dnsserver 127.0.0.1:{DnsPort}");
        Start(pebble, $"-config {WriteConfig(testDir, PebbleEabPort, 15001, eab: true)} -dnsserver 127.0.0.1:{DnsPort}");

        using var http = CreateAcmeHttpClient();
        foreach (var url in new[] { DirectoryUrl, EabDirectoryUrl })
        {
            await WaitUntilAsync(async () => (await http.GetAsync(url)).IsSuccessStatusCode, url.ToString(), () => Logs);
        }

        await WaitUntilAsync(async () => (await ChallSrv.PostAsJsonAsync("clear-txt", new { host = "probe.test." })).IsSuccessStatusCode, "challtestsrv", () => Logs);
    }

    private void Start(string file, string args)
    {
        var psi = new ProcessStartInfo(file, args)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            WorkingDirectory = _workDir,
        };
        psi.Environment["PEBBLE_VA_NOSLEEP"] = "1";
        psi.Environment["PEBBLE_AUTHZREUSE"] = "0";
        var p = Process.Start(psi) ?? throw new InvalidOperationException($"Could not start {file}");
        var log = Path.Combine(_workDir!, Path.GetFileName(file) + "-" + _processes.Count + ".log");
        p.OutputDataReceived += (_, e) => AppendLog(log, e.Data);
        p.ErrorDataReceived += (_, e) => AppendLog(log, e.Data);
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        _processes.Add(p);
    }

    private readonly Lock _logLock = new();

    private void AppendLog(string path, string? line)
    {
        if (line is null)
        {
            return;
        }

        lock (_logLock)
        {
            File.AppendAllText(path, line + Environment.NewLine);
        }
    }

    /// <summary>Process output collected so far, for diagnosing start-up failures.</summary>
    public string Logs => string.Join(", ", _processes.Select(p => p.HasExited ? $"exited({p.ExitCode})" : "running")) + "\n" + (_workDir is null ? "" : string.Join("\n", Directory.GetFiles(_workDir, "*.log").Select(f => f + ":\n" + File.ReadAllText(f))));

    private string WriteConfig(string testDir, int port, int mgmtPort, bool eab)
    {
        var config = new Dictionary<string, object>
        {
            ["listenAddress"] = $"127.0.0.1:{port}",
            ["managementListenAddress"] = $"127.0.0.1:{mgmtPort}",
            ["certificate"] = Path.Combine(testDir, "certs", "localhost", "cert.pem"),
            ["privateKey"] = Path.Combine(testDir, "certs", "localhost", "key.pem"),
            ["httpPort"] = 5002,
            ["tlsPort"] = 5001,
            ["ocspResponderURL"] = "",
            ["externalAccountBindingRequired"] = eab,
            ["retryAfter"] = new { authz = 1, order = 1 },
        };
        if (eab)
        {
            config["externalAccountMACKeys"] = new Dictionary<string, string> { [EabCredentials.Kid] = EabCredentials.Key };
        }

        var path = Path.Combine(_workDir!, $"pebble-{port}.json");
        File.WriteAllText(path, JsonSerializer.Serialize(new { pebble = config }));
        return path;
    }

    private static async Task WaitUntilAsync(Func<Task<bool>> probe, string what, Func<string> diagnostics)
    {
        Exception? last = null;
        for (var i = 0; i < 100; i++)
        {
            try
            {
                if (await probe())
                {
                    return;
                }
            }
            catch (HttpRequestException ex)
            {
                last = ex;
            }

            await Task.Delay(100);
        }

        throw new TimeoutException($"{what} did not start. Last error: {last?.Message} {last?.InnerException?.Message}\n{diagnostics()}");
    }

    private static string? FindBinary(string name)
    {
        var dirs = new List<string?> { Environment.GetEnvironmentVariable("PEBBLE_BIN_DIR"), "/opt/tools" };
        dirs.AddRange((Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator));
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        dirs.Add(Path.Combine(home, "go", "bin"));
        foreach (var dir in dirs.Where(d => !string.IsNullOrEmpty(d)))
        {
            foreach (var candidate in new[] { name, name + ".exe" })
            {
                var path = Path.Combine(dir!, candidate);
                if (File.Exists(path))
                {
                    return path;
                }
            }
        }

        return null;
    }

    private static string? FindPebbleTestDir()
    {
        var modRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "go", "pkg", "mod", "github.com", "letsencrypt", "pebble");
        if (!Directory.Exists(modRoot))
        {
            return null;
        }

        return Directory.GetDirectories(modRoot, "v2@*").OrderDescending().Select(d => Path.Combine(d, "test")).FirstOrDefault(Directory.Exists);
    }

    public ValueTask DisposeAsync()
    {
        foreach (var p in _processes)
        {
            try
            {
                p.Kill(entireProcessTree: true);
                p.WaitForExit(5000);
            }
            catch (InvalidOperationException)
            {
            }

            p.Dispose();
        }

        ChallSrv.Dispose();
        PebbleRoot?.Dispose();
        if (_workDir is not null)
        {
            try
            {
                Directory.Delete(_workDir, recursive: true);
            }
            catch (IOException)
            {
            }
        }

        return ValueTask.CompletedTask;
    }
}

[CollectionDefinition(Name)]
public sealed class PebbleCollection : ICollectionFixture<PebbleFixture>
{
    public const string Name = "pebble";
}

/// <summary>dns-01 solver that writes TXT records straight into pebble-challtestsrv.</summary>
public sealed class ChallTestSrvSolver(HttpClient challSrv) : EasyCert.Acme.IDnsChallengeSolver
{
    public List<string> Presented { get; } = [];

    public async Task PresentAsync(string domain, string txtValue, CancellationToken ct)
    {
        Presented.Add(domain);
        using var r = await challSrv.PostAsJsonAsync("set-txt", new { host = $"_acme-challenge.{domain}.", value = txtValue }, ct);
        r.EnsureSuccessStatusCode();
    }

    public async Task CleanupAsync(string domain, string txtValue, CancellationToken ct)
    {
        using var r = await challSrv.PostAsJsonAsync("clear-txt", new { host = $"_acme-challenge.{domain}." }, ct);
        r.EnsureSuccessStatusCode();
    }
}

internal static class IpEndPoints
{
    public static IPEndPoint ChallSrvDns => new(IPAddress.Loopback, PebbleFixture.DnsPort);
}
