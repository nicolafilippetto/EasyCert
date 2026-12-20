namespace EasyCert.Agent.Entra;

/// <summary>
/// Signing in to Microsoft Entra ID with the agent's sign-in certificate, and renewing that certificate
/// before it expires (addKey with a proof of possession: no extra permission is needed for that).
/// </summary>
public sealed class EntraConnection(EntraCredentialStore store, HttpMessageHandler? handler = null, TimeProvider? time = null)
{
    /// <summary>A new sign-in certificate is added this long before the current one expires.</summary>
    public static readonly TimeSpan RenewBefore = TimeSpan.FromDays(60);

    private readonly TimeProvider _time = time ?? TimeProvider.System;

    public static EntraConnection ForThisSystem(AgentOptions options) => new(EntraCredentialStore.ForThisSystem(options.ResolveStateDirectory()));

    public EntraCredentialStore Store => store;

    /// <summary>
    /// A client signed in with the current certificate. Right after a renewal Entra may not accept the new
    /// one yet: then the previous one is used. Once the new one works, the previous one is removed.
    /// </summary>
    public async Task<EntraClient> ConnectAsync(EntraOptions options, CancellationToken ct)
    {
        var state = store.LoadState();
        var current = state.Current is { Length: > 0 } t ? store.Load(t) : null;
        if (current is null)
        {
            throw new EntraException("This agent has no sign-in certificate for Microsoft Entra ID: connect it first (Entra ID in the agent window, or easycert-agent setup).");
        }

        var client = new EntraClient(options, current, handler, _time, ownsCertificate: true);
        try
        {
            await client.GetTokenAsync(ct);
        }
        catch (EntraException) when (state.Previous is { Length: > 0 } previous && store.Load(previous) is { } old)
        {
            client.Dispose();
            var fallback = new EntraClient(options, old, handler, _time, ownsCertificate: true);
            try
            {
                await fallback.GetTokenAsync(ct);
                return fallback;
            }
            catch
            {
                fallback.Dispose();
                throw;
            }
        }
        catch
        {
            client.Dispose();
            throw;
        }

        await ForgetPreviousAsync(client, state, ct);
        return client;
    }

    /// <summary>After a renewal, once the new certificate signs in: removes the previous one from Entra and from this server.</summary>
    private async Task ForgetPreviousAsync(EntraClient client, EntraCredentialState state, CancellationToken ct)
    {
        if (state.Previous is not { Length: > 0 } previous)
        {
            return;
        }

        if (state.PreviousKeyId is { } keyId)
        {
            try
            {
                await client.RemoveOwnKeyAsync(keyId, ct);
            }
            catch (EntraException)
            {
                // It expires on its own; the private key is deleted below anyway.
            }
        }

        store.Delete(previous);
        state.Previous = null;
        state.PreviousKeyId = null;
        store.SaveState(state);
    }

    /// <summary>
    /// Adds a new sign-in certificate to the agent's app registration when the current one expires within
    /// <see cref="RenewBefore"/>; tried at most once a day. Returns what happened, or null when nothing was due.
    /// </summary>
    public async Task<string?> RenewIfNeededAsync(EntraOptions options, CancellationToken ct)
    {
        var state = store.LoadState();
        var now = _time.GetUtcNow();
        using (var current = state.Current is { Length: > 0 } t ? store.Load(t) : null)
        {
            if (current is null || current.NotAfter.ToUniversalTime() - now.UtcDateTime > RenewBefore)
            {
                return null;
            }
        }

        if (state.LastRenewalAttempt is { } last && now - last < TimeSpan.FromDays(1))
        {
            return null;
        }

        state.LastRenewalAttempt = now;
        store.SaveState(state);

        string? created = null;
        try
        {
            using var client = await ConnectAsync(options, ct);
            state = store.LoadState();
            created = store.Create(now);
            using var next = store.Load(created) ?? throw new EntraException("The new sign-in certificate could not be read back.");
            // The first certificate is uploaded by hand, so its key ID is not known: look it up.
            var previousKeyId = state.CurrentKeyId ?? (state.Current is { Length: > 0 } c ? await client.FindOwnKeyIdAsync(c, ct) : null);
            var keyId = await client.AddOwnKeyAsync(next, ct);

            var previous = state.Current;
            state.Previous = previous;
            state.PreviousKeyId = previousKeyId;
            state.Current = created;
            state.CurrentKeyId = keyId;
            state.LastRenewalError = null;
            store.SaveState(state);
            store.WritePublicCertificate(next);
            var done = $"New sign-in certificate {created} added to the app registration (valid until {next.NotAfter:yyyy-MM-dd}).";
            return previousKeyId is null && previous is not null
                ? done + $" The previous certificate {previous} cannot be removed automatically: once the new one works, delete it from Certificates & secrets of the agent's app registration."
                : done;
        }
        catch (Exception ex) when (ex is EntraException or HttpRequestException or IOException or System.Security.Cryptography.CryptographicException
            || (ex is TaskCanceledException && !ct.IsCancellationRequested))
        {
            if (created is not null && store.LoadState().Current != created)
            {
                store.Delete(created);
            }

            state = store.LoadState();
            state.LastRenewalError = ex.Message;
            store.SaveState(state);
            throw;
        }
    }
}
