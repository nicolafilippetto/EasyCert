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

    /// <summary>
    /// After a renewal, once the new certificate signs in: deletes the previous one from this server and removes
    /// it from Entra. If Entra does not remove it, it stays in the list and is tried again once a day.
    /// </summary>
    private async Task ForgetPreviousAsync(EntraClient client, EntraCredentialState state, CancellationToken ct)
    {
        if (state.Previous is { Length: > 0 } previous)
        {
            if (state.PreviousKeyId is { } keyId)
            {
                using var old = store.Load(previous);
                state.KeysToRemove.Add(new EntraKeyToRemove(keyId, previous, old?.NotAfter.ToUniversalTime()));
                state.LastRemovalAttempt = null;
            }

            state.Previous = null;
            state.PreviousKeyId = null;
            store.SaveState(state);
            store.Delete(previous);
        }

        if (!RemovalDue(state))
        {
            return;
        }

        var now = _time.GetUtcNow();
        state.LastRemovalAttempt = now;
        state.LastRemovalError = null;
        foreach (var key in state.KeysToRemove.ToList())
        {
            if (key.Expires is { } expires && expires < now)
            {
                state.KeysToRemove.Remove(key);
                continue;
            }

            try
            {
                await client.RemoveOwnKeyAsync(key.KeyId, ct);
                state.KeysToRemove.Remove(key);
            }
            catch (Exception ex) when (ex is EntraException or HttpRequestException || (ex is TaskCanceledException && !ct.IsCancellationRequested))
            {
                if (await IsGoneAsync(client, key.KeyId, ex, ct))
                {
                    state.KeysToRemove.Remove(key);
                }
                else
                {
                    state.LastRemovalError = $"the previous sign-in certificate {key.Thumbprint} could not be removed from the app registration ({ex.Message}). "
                        + "Tried again every day; you can also delete it from Certificates & secrets.";
                }
            }
        }

        store.SaveState(state);
    }

    private bool RemovalDue(EntraCredentialState state)
        => state.KeysToRemove.Count > 0 && (state.LastRemovalAttempt is not { } last || _time.GetUtcNow() - last >= TimeSpan.FromDays(1));

    /// <summary>The key is not there any more (removed by hand, or by an attempt whose answer was lost).</summary>
    private static async Task<bool> IsGoneAsync(EntraClient client, Guid keyId, Exception failure, CancellationToken ct)
    {
        try
        {
            return failure is EntraException && await client.HasOwnKeyAsync(keyId, ct) == false;
        }
        catch (Exception ex) when (ex is HttpRequestException || (ex is TaskCanceledException && !ct.IsCancellationRequested))
        {
            return false;
        }
    }

    /// <summary>
    /// Between renewals: finishes the last one (an hour later, when Entra knows the new certificate) by removing
    /// the previous certificate. Returns what was done, or null.
    /// </summary>
    private async Task<string?> FinishRenewalAsync(EntraOptions options, EntraCredentialState state, CancellationToken ct)
    {
        var waiting = state.Previous is { Length: > 0 }
            && (state.LastRenewalAttempt is not { } renewed || _time.GetUtcNow() - renewed >= TimeSpan.FromHours(1));
        if (!waiting && !RemovalDue(state))
        {
            return null;
        }

        using (await ConnectAsync(options, ct))
        {
        }

        var after = store.LoadState();
        return after.LastRemovalError is { Length: > 0 } error
            ? throw new EntraException(char.ToUpperInvariant(error[0]) + error[1..])
            : after.Previous is null && after.KeysToRemove.Count == 0 ? "The previous sign-in certificate is no longer in use: its key was deleted from this server." : null;
    }

    /// <summary>
    /// Adds a new sign-in certificate to the agent's app registration when the current one expires within
    /// <see cref="RenewBefore"/>, and removes the one it replaced; each is tried at most once a day. Returns what
    /// happened, or null when nothing was due.
    /// </summary>
    public async Task<string?> RenewIfNeededAsync(EntraOptions options, CancellationToken ct)
    {
        var state = store.LoadState();
        var now = _time.GetUtcNow();
        bool renewalDue;
        using (var current = state.Current is { Length: > 0 } t ? store.Load(t) : null)
        {
            if (current is null)
            {
                return null;
            }

            renewalDue = current.NotAfter.ToUniversalTime() - now.UtcDateTime <= RenewBefore;
        }

        if (!renewalDue)
        {
            return await FinishRenewalAsync(options, state, ct);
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
