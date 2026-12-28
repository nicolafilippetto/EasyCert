using System.Security.Cryptography;
using System.Text.Json;
using EasyCert.Agent.Installers;
using EasyCert.Contracts;
using EasyCert.Crypto;
using Microsoft.Extensions.Options;

namespace EasyCert.Agent;

/// <summary>
/// Main loop: heartbeat (reporting what is configured locally), install the certificates the portal
/// allows to the targets configured here, report results, renew the identity, self-update.
/// </summary>
public sealed class AgentWorker : BackgroundService
{
    private readonly IOptionsMonitor<AgentOptions> _options;
    private readonly InstallerRegistry _installers;
    private readonly CommandRunner _runner;
    private readonly Updater _updater;
    private readonly ILogger<AgentWorker> _logger;
    private readonly SemaphoreSlim _wake = new(0, 1);
    private TimeSpan _poll = TimeSpan.FromSeconds(60);
    private DateTimeOffset _nextEntraCheck;

    public AgentWorker(IOptionsMonitor<AgentOptions> options, InstallerRegistry installers, CommandRunner runner, Updater updater, ILogger<AgentWorker> logger)
    {
        _options = options;
        _installers = installers;
        _runner = runner;
        _updater = updater;
        _logger = logger;

        // A change made with the setup screens is applied right away instead of at the next poll.
        options.OnChange(_ => Wake());
    }

    public void Wake()
    {
        try
        {
            _wake.Release();
        }
        catch (SemaphoreFullException)
        {
            // Already woken.
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        LogProblems(_options.CurrentValue);
        _logger.LogInformation("EasyCert agent {Version} starting; {Count} certificate(s) configured on this server", AgentInfo.Version, _options.CurrentValue.Certificates.Count);
        var failures = 0;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await CycleAsync(stoppingToken);
                failures = 0;
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
            {
                failures++;
                _logger.LogWarning(ex, "Cycle failed ({Failures} in a row)", failures);
                RecordError(ex.Message);
            }

            var delay = failures == 0 ? _poll : TimeSpan.FromSeconds(Math.Min(_poll.TotalSeconds * failures, 900));
            if (await _wake.WaitAsync(delay, stoppingToken))
            {
                // The configuration file is often written in several steps: let it settle.
                await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);
                LogProblems(_options.CurrentValue);
            }
        }
    }

    private void LogProblems(AgentOptions opts)
    {
        foreach (var p in _installers.Validate(opts))
        {
            _logger.LogError("Configuration problem: {Problem}", p);
        }
    }

    private void RecordError(string message)
    {
        try
        {
            var store = new StateStore(_options.CurrentValue.ResolveStateDirectory());
            var state = store.Load();
            state.LastError = message;
            store.Save(state);
        }
        catch (IOException)
        {
            // Best effort: the log has it.
        }
    }

    public async Task CycleAsync(CancellationToken ct)
    {
        var opts = _options.CurrentValue;
        var stateDirectory = opts.ResolveStateDirectory();
        var identity = new IdentityStore(stateDirectory);
        var stateStore = new StateStore(stateDirectory);
        if (!identity.IsEnrolled)
        {
            _logger.LogWarning("This server is not associated with EasyCert yet. Run: easycert-agent install --server <address> --code <association code>");
            return;
        }

        using var clientCert = identity.LoadClientCertificate();
        using var ca = identity.LoadCa();
        if (Convert.ToHexStringLower(SHA256.HashData(ca.RawData)) != ServerConnection.NormalizeFingerprint(opts.CaFingerprint))
        {
            throw new InvalidOperationException("The stored agent CA does not match Agent:CaFingerprint; install the agent again with a new association code.");
        }

        using var server = new ServerConnection(opts, ca, clientCert);
        if (await Enrollment.RenewIfNeededAsync(server, identity, clientCert, ct))
        {
            _logger.LogInformation("Renewed the agent identity certificate");
        }

        await RenewEntraSignInAsync(opts, ct);

        var state = stateStore.Load();
        var reports = state.PendingReports.ToList();
        var scheduled = state.Grants
            .Where(g => g.Value.ScheduledAt is not null && g.Value.Thumbprint is not null)
            .Select(g => new ScheduledInstall(g.Key, g.Value.Thumbprint!, g.Value.ScheduledAt!.Value))
            .ToList();
        var response = await server.PostAsync<HeartbeatResponse>(AgentApi.Heartbeat, new HeartbeatRequest(
            AgentInfo.Version, Environment.MachineName, System.Runtime.InteropServices.RuntimeInformation.OSDescription, Configured(opts), reports, scheduled), ct);

        state.PendingReports.RemoveAll(reports.Contains);
        state.ServerState = response.State;
        state.ServerUrl = opts.ServerUrl;
        state.LastContactAt = DateTimeOffset.UtcNow;
        state.LastError = null;
        _poll = TimeSpan.FromSeconds(Math.Clamp(response.PollSeconds, 10, 3600));

        if (response.State != AgentState.Approved)
        {
            stateStore.Save(state);
            _logger.LogInformation("Agent state is {State}; waiting for an administrator.", response.State);
            return;
        }

        // Remember what the portal allows, for the setup screens; forget what it no longer allows.
        foreach (var gone in state.Grants.Keys.Where(k => response.Grants.All(g => g.GrantId != k)).ToList())
        {
            state.Grants.Remove(gone);
        }

        foreach (var grant in response.Grants)
        {
            var gs = state.Grants.TryGetValue(grant.GrantId, out var existing) ? existing : state.Grants[grant.GrantId] = new GrantState();
            gs.CertificateId = grant.CertificateId;
            gs.CertificateName = grant.CertificateName;
            gs.DnsNames = grant.DnsNames.ToList();
            gs.NotAfter = grant.NotAfter;
            gs.Thumbprint = grant.Thumbprint;
        }

        stateStore.Save(state);
        foreach (var grant in response.Grants)
        {
            await ApplyAsync(server, opts, stateStore, state, grant, ct);
        }

        if (response.Update is not null && opts.AllowUpdates)
        {
            await _updater.TryUpdateAsync(server, response.Update, ct);
        }
    }

    /// <summary>Renews the Microsoft Entra ID sign-in certificate before it expires (checked hourly).</summary>
    private async Task RenewEntraSignInAsync(AgentOptions opts, CancellationToken ct)
    {
        if (opts.Entra is not { IsConfigured: true } entra || DateTimeOffset.UtcNow < _nextEntraCheck)
        {
            return;
        }

        _nextEntraCheck = DateTimeOffset.UtcNow.AddHours(1);
        try
        {
            if (await Entra.EntraConnection.ForThisSystem(opts).RenewIfNeededAsync(entra, ct) is { } done)
            {
                _logger.LogInformation("Microsoft Entra ID: {Result}", done);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Microsoft Entra ID: renewing the sign-in certificate or removing the previous one failed; retried tomorrow");
        }
    }

    /// <summary>What is configured on this server, as shown in the portal.</summary>
    internal static List<ConfiguredCertificate> Configured(AgentOptions opts)
        => opts.Certificates
            .Where(c => c.Value.Count > 0)
            .Take(200)
            .Select(c => new ConfiguredCertificate(c.Key, c.Value.Take(20).Select(TargetText.Describe).ToList(), WindowDescription(opts, c.Key)))
            .ToList();

    /// <summary>The installation window of a certificate as shown in the portal; null = as soon as received.</summary>
    internal static string? WindowDescription(AgentOptions opts, string certificateName)
    {
        try
        {
            return opts.WindowFor(certificateName)?.ToString();
        }
        catch (FormatException)
        {
            return "not valid: new versions wait until it is fixed";
        }
    }

    /// <summary>What to do with a granted certificate whose targets are configured here.</summary>
    internal enum Decision
    {
        UpToDate,

        /// <summary>A failed attempt is retried later.</summary>
        RetryLater,

        /// <summary>The new version waits for the installation window.</summary>
        Wait,
        Install,
    }

    /// <summary>
    /// Decides whether to install now. New versions of a certificate already installed wait for the
    /// installation window, except for "Install now" from the portal and when the installed version
    /// would expire before the window opens. A first installation, or a change of the targets made on
    /// this server, is applied at once: someone just asked for it.
    /// </summary>
    internal static (Decision Decision, DateTimeOffset? WindowOpens, bool InstallNowRequest) Decide(
        GrantState gs, CertificateGrant grant, string configHash, AgentOptions opts, DateTimeOffset now, TimeZoneInfo zone)
    {
        if (string.Equals(gs.InstalledThumbprint, grant.Thumbprint, StringComparison.OrdinalIgnoreCase) && gs.InstalledConfigHash == configHash)
        {
            return (Decision.UpToDate, null, false);
        }

        var installNow = grant.InstallNowRequestedAt is { } requested && requested != gs.HandledInstallNowAt;
        var localChange = gs.InstalledThumbprint is null || gs.InstalledConfigHash != configHash;
        if (!installNow && !localChange)
        {
            InstallWindow? window;
            var valid = true;
            try
            {
                window = opts.WindowFor(grant.CertificateName);
            }
            catch (FormatException)
            {
                window = null;
                valid = false;
            }

            if (window is not null || !valid)
            {
                var local = TimeZoneInfo.ConvertTime(now, zone).DateTime;
                DateTimeOffset? opens = window is null ? null : ToOffset(window.NextOpen(local), zone);
                var open = window?.IsOpen(local) ?? false;

                // Never let the installed version expire while waiting (an invalid window never opens:
                // install anyway on the last day).
                var expiresFirst = gs.InstalledNotAfter is { } expires && expires <= (opens ?? now.AddDays(1)).AddHours(1);
                if (!open && !expiresFirst)
                {
                    return (Decision.Wait, opens, false);
                }
            }
        }

        if (!installNow && !gs.LastSuccess
            && string.Equals(gs.LastAttemptThumbprint, grant.Thumbprint, StringComparison.OrdinalIgnoreCase) && gs.LastAttemptConfigHash == configHash
            && gs.LastAttemptAt is { } last && now - last < TimeSpan.FromMinutes(opts.RetryFailedAfterMinutes))
        {
            return (Decision.RetryLater, null, false);
        }

        return (Decision.Install, null, installNow);
    }

    private static DateTimeOffset ToOffset(DateTime local, TimeZoneInfo zone)
    {
        // A local time skipped by a daylight-saving change does not exist: use the first valid minute after it.
        while (zone.IsInvalidTime(local))
        {
            local = local.AddMinutes(1);
        }

        return new DateTimeOffset(local, zone.GetUtcOffset(local));
    }

    /// <summary>Changes whenever a target of the certificate changes, so that the new settings get applied.</summary>
    internal static string ConfigHash(IReadOnlyList<TargetOptions> targets)
        => Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(targets, AgentApi.Json)))[..16];

    private async Task ApplyAsync(ServerConnection server, AgentOptions opts, StateStore stateStore, AgentStateData state, CertificateGrant grant, CancellationToken ct)
    {
        var targets = opts.TargetsFor(grant.CertificateName);
        if (targets.Count == 0)
        {
            return; // Allowed by the portal but not configured here: nothing to do until it is.
        }

        var gs = state.Grants[grant.GrantId];
        var hash = ConfigHash(targets);
        var (decision, opens, installNow) = Decide(gs, grant, hash, opts, DateTimeOffset.UtcNow, TimeZoneInfo.Local);
        if (decision == Decision.Wait)
        {
            if (gs.ScheduledAt != opens)
            {
                gs.ScheduledAt = opens;
                stateStore.Save(state);
                _logger.LogInformation(
                    "New version of {Certificate} received; it will be installed in the installation window ({Window})",
                    grant.CertificateName, opens is { } at ? $"from {at:yyyy-MM-dd HH:mm}" : "not valid: fix it");
            }

            return;
        }

        if (gs.ScheduledAt is not null)
        {
            gs.ScheduledAt = null;
            stateStore.Save(state);
        }

        if (decision != Decision.Install)
        {
            return;
        }

        if (installNow)
        {
            gs.HandledInstallNowAt = grant.InstallNowRequestedAt;
            _logger.LogInformation("Installing {Certificate} now, as asked from the portal", grant.CertificateName);
        }

        gs.LastAttemptAt = DateTimeOffset.UtcNow;
        gs.LastAttemptThumbprint = grant.Thumbprint;
        gs.LastAttemptConfigHash = hash;
        var (success, message) = await InstallAsync(server, opts, grant, targets, ct);
        if (success)
        {
            gs.InstalledThumbprint = grant.Thumbprint;
            gs.InstalledConfigHash = hash;
            gs.InstalledNotAfter = grant.NotAfter;
            _logger.LogInformation("Installed {Certificate}: {Message}", grant.CertificateName, message);
        }
        else
        {
            _logger.LogError("Installing {Certificate} failed: {Message}", grant.CertificateName, message);
        }

        gs.LastSuccess = success;
        gs.LastMessage = message;
        state.PendingReports.Add(new DeploymentReport(
            grant.GrantId, grant.Thumbprint, success, message.Length > 2000 ? message[..2000] : message, DateTimeOffset.UtcNow,
            installNow ? grant.InstallNowRequestedAt : null));
        stateStore.Save(state);
    }

    /// <summary>Installs to every target; the result is a success only if all of them succeed.</summary>
    private async Task<(bool Success, string Message)> InstallAsync(ServerConnection server, AgentOptions opts, CertificateGrant grant, IReadOnlyList<TargetOptions> targets, CancellationToken ct)
    {
        CertificateMaterial material;
        CertificateBundle bundle;
        try
        {
            material = await server.GetAsync<CertificateMaterial>(string.Format(System.Globalization.CultureInfo.InvariantCulture, AgentApi.Material, grant.GrantId), ct);
            bundle = CertificateBundle.FromPem(material.FullChainPem, material.PrivateKeyPem);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return (false, "Could not get the certificate: " + ex.Message);
        }

        using (bundle)
        {
            var results = new List<string>();
            var failed = 0;
            for (var i = 0; i < targets.Count; i++)
            {
                var target = targets[i];
                try
                {
                    results.Add($"{TargetText.Describe(target)}: {await InstallTargetAsync(opts, grant, material, bundle, target, $"{grant.CertificateName} #{i + 1}", ct)}");
                }
                catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
                {
                    failed++;
                    results.Add($"{TargetText.Describe(target)}: FAILED: {ex.Message}");
                    _logger.LogError(ex, "Installing {Certificate} to {Target} failed", grant.CertificateName, TargetText.Describe(target));
                }
            }

            var summary = failed == 0 ? "" : $"{failed} of {targets.Count} target(s) failed. ";
            return (failed == 0, summary + string.Join(" | ", results));
        }
    }

    private async Task<string> InstallTargetAsync(AgentOptions opts, CertificateGrant grant, CertificateMaterial material, CertificateBundle bundle, TargetOptions target, string label, CancellationToken ct)
    {
        var installer = _installers.Find(target.Type) ?? throw new InvalidOperationException($"Unknown target type {target.Type}.");
        var problems = _installers.ValidateTarget(label, target, opts.AllowedPaths).ToList();
        if (problems.Count > 0)
        {
            throw new InvalidOperationException(string.Join(" ", problems));
        }

        Verify(bundle, grant, target);
        var placeholders = new Dictionary<string, string>
        {
            ["thumbprint"] = bundle.ThumbprintSha1,
            ["directory"] = target.Directory ?? "",
        };
        if (target.PreCommand is not null)
        {
            await _runner.RunHookAsync("Pre", target.PreCommand, placeholders, ct);
        }

        var result = await installer.InstallAsync(new InstallContext(target, grant, material, bundle, opts), ct);
        if (target.PostCommand is not null)
        {
            await _runner.RunHookAsync("Post", target.PostCommand, placeholders, ct);
            result += "; command after succeeded";
        }

        return result;
    }

    /// <summary>Sanity checks on what the server sent, before anything touches the system.</summary>
    internal static void Verify(CertificateBundle bundle, CertificateGrant grant, TargetOptions target)
    {
        if (!string.Equals(bundle.ThumbprintSha1, grant.Thumbprint, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("The certificate received does not match the expected thumbprint.");
        }

        var now = DateTime.UtcNow;
        if (bundle.Leaf.NotAfter.ToUniversalTime() <= now || bundle.Leaf.NotBefore.ToUniversalTime() > now.AddHours(1))
        {
            throw new InvalidOperationException($"The certificate is not currently valid ({bundle.Leaf.NotBefore:u} - {bundle.Leaf.NotAfter:u}).");
        }

        var san = bundle.Leaf.Extensions.OfType<System.Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension>().FirstOrDefault();
        // Every identity in the certificate counts: DNS names and IP addresses (an IP must be listed as such).
        var names = (san?.EnumerateDnsNames() ?? []).Concat(san?.EnumerateIPAddresses().Select(ip => ip.ToString()) ?? []).ToList();
        if (!NameMatcher.AllCovered(names, target.AllowedNames))
        {
            throw new InvalidOperationException($"The certificate names ({string.Join(", ", names)}) are not allowed by this target's AllowedNames.");
        }
    }

    public override void Dispose()
    {
        _wake.Dispose();
        base.Dispose();
    }
}
