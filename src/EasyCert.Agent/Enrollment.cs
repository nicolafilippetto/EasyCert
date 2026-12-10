using System.Security.Cryptography;
using EasyCert.Contracts;

namespace EasyCert.Agent;

public sealed class Enrollment(AgentOptions options, IdentityStore identity, StateStore stateStore, ILogger<Enrollment> logger)
{
    public async Task<EnrollResponse> EnrollAsync(string token, CancellationToken ct)
    {
        using var key = IdentityStore.NewKey();
        var hostname = Environment.MachineName;
        var request = new EnrollRequest(token.Trim(), IdentityStore.CreateCsrPem(key, hostname), hostname, System.Runtime.InteropServices.RuntimeInformation.OSDescription, AgentInfo.Version);
        using var pinnedCa = await ServerConnection.FetchPinnedCaAsync(options, ct);
        using var server = new ServerConnection(options, pinnedCa, clientCertificate: null);
        var response = await server.PostAsync<EnrollResponse>(AgentApi.Enroll, request, ct);

        // The CA returned must be the one we pinned.
        using var ca = System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(response.CaCertificatePem);
        if (!ca.RawData.AsSpan().SequenceEqual(pinnedCa.RawData))
        {
            throw new CryptographicException("The server returned a CA certificate that does not match Agent:CaFingerprint.");
        }

        identity.Save(key, response.ClientCertificatePem, pinnedCa.ExportCertificatePem() + "\n");
        var state = stateStore.Load();
        state.AgentId = response.AgentId;
        stateStore.Save(state);
        logger.LogInformation("Enrolled as agent {AgentId}. An administrator must approve it in the portal.", response.AgentId);
        return response;
    }

    /// <summary>Renews the client certificate when less than a third of its lifetime is left.</summary>
    public async Task RenewIfNeededAsync(ServerConnection server, System.Security.Cryptography.X509Certificates.X509Certificate2 current, CancellationToken ct)
    {
        var lifetime = current.NotAfter - current.NotBefore;
        if (current.NotAfter - DateTime.Now > lifetime / 3)
        {
            return;
        }

        using var key = IdentityStore.NewKey();
        var response = await server.PostAsync<RenewIdentityResponse>(AgentApi.RenewIdentity, new RenewIdentityRequest(IdentityStore.CreateCsrPem(key, Environment.MachineName)), ct);
        identity.Save(key, response.ClientCertificatePem);
        logger.LogInformation("Renewed the agent identity certificate");
    }
}
