using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EasyCert.Contracts;

namespace EasyCert.Agent;

public static class Enrollment
{
    /// <summary>
    /// Enrolls this server: checks the server's agent CA against the fingerprint, sends a CSR with the
    /// single-use secret and stores the identity. The private key never leaves the machine.
    /// </summary>
    public static async Task<EnrollResponse> EnrollAsync(AgentOptions options, string secret, CancellationToken ct)
    {
        using var key = IdentityStore.NewKey();
        var hostname = Environment.MachineName;
        var request = new EnrollRequest(secret.Trim(), IdentityStore.CreateCsrPem(key, hostname), hostname, System.Runtime.InteropServices.RuntimeInformation.OSDescription, AgentInfo.Version);
        using var pinnedCa = await ServerConnection.FetchPinnedCaAsync(options, ct);
        using var server = new ServerConnection(options, pinnedCa, clientCertificate: null);
        var response = await server.PostAsync<EnrollResponse>(AgentApi.Enroll, request, ct);

        // The CA returned must be the one we pinned.
        using var ca = X509Certificate2.CreateFromPem(response.CaCertificatePem);
        if (!ca.RawData.AsSpan().SequenceEqual(pinnedCa.RawData))
        {
            throw new CryptographicException("The server returned a CA certificate that does not match the association code.");
        }

        var stateDirectory = options.ResolveStateDirectory();
        new IdentityStore(stateDirectory).Save(key, response.ClientCertificatePem, pinnedCa.ExportCertificatePem() + "\n");

        // A new identity is a new server for the portal: start from a clean state.
        new StateStore(stateDirectory).Save(new AgentStateData { AgentId = response.AgentId, ServerUrl = options.ServerUrl, ServerState = response.State });
        return response;
    }

    /// <summary>Renews the client certificate when less than a third of its lifetime is left.</summary>
    public static async Task<bool> RenewIfNeededAsync(ServerConnection server, IdentityStore identity, X509Certificate2 current, CancellationToken ct)
    {
        var lifetime = current.NotAfter - current.NotBefore;
        if (current.NotAfter - DateTime.Now > lifetime / 3)
        {
            return false;
        }

        using var key = IdentityStore.NewKey();
        var response = await server.PostAsync<RenewIdentityResponse>(AgentApi.RenewIdentity, new RenewIdentityRequest(IdentityStore.CreateCsrPem(key, Environment.MachineName)), ct);
        identity.Save(key, response.ClientCertificatePem);
        return true;
    }
}
