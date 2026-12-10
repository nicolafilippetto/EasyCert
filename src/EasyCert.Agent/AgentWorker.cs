using EasyCert.Agent.Installers;
using EasyCert.Contracts;
using EasyCert.Crypto;
using Microsoft.Extensions.Options;

namespace EasyCert.Agent;

/// <summary>Main loop: heartbeat, apply desired deployments, report results, renew identity, self-update.</summary>
public sealed class AgentWorker(
    IOptionsMonitor<AgentOptions> options,
    IdentityStore identity,
    StateStore stateStore,
    Enrollment enrollment,
    InstallerRegistry installers,
    CommandRunner runner,
    Updater updater,
    ILogger<AgentWorker> logger) : BackgroundService
{
    private TimeSpan _poll = TimeSpan.FromSeconds(60);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var problems = installers.Validate(options.CurrentValue);
        foreach (var p in problems)
        {
            logger.LogError("Configuration problem: {Problem}", p);
        }

        logger.LogInformation("EasyCert agent {Version} starting with {Count} local action(s)", AgentInfo.Version, options.CurrentValue.Actions.Count);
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
                logger.LogWarning(ex, "Cycle failed ({Failures} in a row)", failures);
            }

            var delay = failures == 0 ? _poll : TimeSpan.FromSeconds(Math.Min(_poll.TotalSeconds * failures, 900));
            await Task.Delay(delay, stoppingToken);
        }
    }

    public async Task CycleAsync(CancellationToken ct)
    {
        var opts = options.CurrentValue;
        if (!identity.IsEnrolled)
        {
            if (string.IsNullOrWhiteSpace(opts.EnrollmentToken))
            {
                logger.LogWarning("Not enrolled. Run 'easycert-agent enroll --token <token>' or set Agent:EnrollmentToken.");
                return;
            }

            await enrollment.EnrollAsync(opts.EnrollmentToken, ct);
        }

        using var clientCert = identity.LoadClientCertificate();
        using var ca = identity.LoadCa();
        if (Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(ca.RawData)) != ServerConnection.NormalizeFingerprint(opts.CaFingerprint))
        {
            throw new InvalidOperationException("The stored agent CA does not match Agent:CaFingerprint; re-enroll the agent.");
        }

        using var server = new ServerConnection(opts, ca, clientCert);
        await enrollment.RenewIfNeededAsync(server, clientCert, ct);

        var state = stateStore.Load();
        var actions = opts.Actions.Select(a => new AgentActionInfo(a.Key, a.Value.Type, a.Value.Description)).ToList();
        var reports = state.PendingReports.ToList();
        var response = await server.PostAsync<HeartbeatResponse>(AgentApi.Heartbeat, new HeartbeatRequest(
            AgentInfo.Version, Environment.MachineName, System.Runtime.InteropServices.RuntimeInformation.OSDescription, actions, reports), ct);

        state.PendingReports.RemoveAll(r => reports.Contains(r));
        _poll = TimeSpan.FromSeconds(Math.Clamp(response.PollSeconds, 10, 3600));

        if (response.State != AgentState.Approved)
        {
            stateStore.Save(state);
            logger.LogInformation("Agent state is {State}; waiting for an administrator.", response.State);
            return;
        }

        foreach (var assignment in response.Deployments)
        {
            await ApplyAsync(server, opts, state, assignment, ct);
        }

        // Forget deployments that were removed in the portal.
        foreach (var gone in state.Deployments.Keys.Where(k => response.Deployments.All(d => d.DeploymentId != k)).ToList())
        {
            state.Deployments.Remove(gone);
        }

        stateStore.Save(state);

        if (response.Update is not null && opts.AllowUpdates)
        {
            await updater.TryUpdateAsync(server, response.Update, ct);
        }
    }

    private async Task ApplyAsync(ServerConnection server, AgentOptions opts, AgentStateData state, DeploymentAssignment assignment, CancellationToken ct)
    {
        var ds = state.Deployments.TryGetValue(assignment.DeploymentId, out var existing) ? existing : state.Deployments[assignment.DeploymentId] = new DeploymentState();
        if (string.Equals(ds.InstalledThumbprint, assignment.Thumbprint, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (!ds.LastSuccess && string.Equals(ds.LastAttemptThumbprint, assignment.Thumbprint, StringComparison.OrdinalIgnoreCase)
            && ds.LastAttemptAt is { } last && DateTimeOffset.UtcNow - last < TimeSpan.FromMinutes(opts.RetryFailedAfterMinutes))
        {
            return;
        }

        ds.LastAttemptAt = DateTimeOffset.UtcNow;
        ds.LastAttemptThumbprint = assignment.Thumbprint;
        string message;
        bool success;
        try
        {
            message = await InstallAsync(server, opts, assignment, ct);
            success = true;
            ds.InstalledThumbprint = assignment.Thumbprint;
            logger.LogInformation("Installed {Certificate} with action {Action}: {Message}", assignment.CertificateName, assignment.Action, message);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            success = false;
            message = ex.Message;
            logger.LogError(ex, "Installing {Certificate} with action {Action} failed", assignment.CertificateName, assignment.Action);
        }

        ds.LastSuccess = success;
        state.PendingReports.Add(new DeploymentReport(assignment.DeploymentId, assignment.Thumbprint, success, message, DateTimeOffset.UtcNow));
        stateStore.Save(state);
    }

    private async Task<string> InstallAsync(ServerConnection server, AgentOptions opts, DeploymentAssignment assignment, CancellationToken ct)
    {
        // The action and everything it does come from the local configuration only.
        if (!opts.Actions.TryGetValue(assignment.Action, out var action))
        {
            throw new InvalidOperationException($"No local action named \"{assignment.Action}\" is configured on this server.");
        }

        var installer = installers.Find(action.Type) ?? throw new InvalidOperationException($"Unknown action type {action.Type}.");
        var problems = installer.Validate(assignment.Action, action).ToList();
        if (problems.Count > 0)
        {
            throw new InvalidOperationException(string.Join(" ", problems));
        }

        var material = await server.GetAsync<CertificateMaterial>(string.Format(System.Globalization.CultureInfo.InvariantCulture, AgentApi.Material, assignment.DeploymentId), ct);
        using var bundle = CertificateBundle.FromPem(material.FullChainPem, material.PrivateKeyPem);
        Verify(bundle, assignment, action);

        var placeholders = new Dictionary<string, string>
        {
            ["thumbprint"] = bundle.ThumbprintSha1,
            ["directory"] = action.Directory ?? "",
        };
        if (action.PreCommand is not null)
        {
            await runner.RunHookAsync("Pre", action.PreCommand, placeholders, ct);
        }

        var result = await installer.InstallAsync(new InstallContext(assignment.Action, action, assignment, material, bundle), ct);

        if (action.PostCommand is not null)
        {
            await runner.RunHookAsync("Post", action.PostCommand, placeholders, ct);
            result += "; post command succeeded";
        }

        return result;
    }

    /// <summary>Sanity checks on what the server sent, before anything touches the system.</summary>
    internal static void Verify(CertificateBundle bundle, DeploymentAssignment assignment, ActionOptions action)
    {
        if (!string.Equals(bundle.ThumbprintSha1, assignment.Thumbprint, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("The certificate received does not match the expected thumbprint.");
        }

        var now = DateTime.UtcNow;
        if (bundle.Leaf.NotAfter.ToUniversalTime() <= now || bundle.Leaf.NotBefore.ToUniversalTime() > now.AddHours(1))
        {
            throw new InvalidOperationException($"The certificate is not currently valid ({bundle.Leaf.NotBefore:u} - {bundle.Leaf.NotAfter:u}).");
        }

        var san = bundle.Leaf.Extensions.OfType<System.Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension>().FirstOrDefault();
        var names = san?.EnumerateDnsNames().ToList() ?? [];
        if (!NameMatcher.AllCovered(names, action.AllowedNames))
        {
            throw new InvalidOperationException($"The certificate names ({string.Join(", ", names)}) are not allowed by this action's AllowedNames.");
        }
    }
}
