using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EasyCert.Agent;

namespace EasyCert.Tests;

/// <summary>
/// The agent's identity must work as a TLS client certificate on every system: on Windows the TLS stack
/// (Schannel) refuses keys held only in the process, which broke every connection after the association.
/// </summary>
public class AgentIdentityTlsTests
{
    public static TheoryData<SslProtocols> Protocols()
    {
        var data = new TheoryData<SslProtocols> { SslProtocols.Tls12 };
        // TLS 1.3 needs Windows Server 2022 / Windows 11 or later, or OpenSSL 1.1.1.
        if (!OperatingSystem.IsWindows() || OperatingSystem.IsWindowsVersionAtLeast(10, 0, 20348))
        {
            data.Add(SslProtocols.Tls13);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Protocols))]
    public async Task The_agent_identity_authenticates_a_tls_connection(SslProtocols protocol)
    {
        var dir = Directory.CreateTempSubdirectory("easycert-identity").FullName;
        try
        {
            // The identity as the agent stores it after the association.
            using var key = IdentityStore.NewKey();
            var request = new CertificateRequest("CN=agent.example.test", key, HashAlgorithmName.SHA384);
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
            using var issued = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
            var store = new IdentityStore(dir);
            store.Save(key, issued.ExportCertificatePem(), issued.ExportCertificatePem());
            using var client = store.LoadClientCertificate();
            await Handshake(client, protocol);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    /// <summary>The cause of the bug: on Windows a key held only in the process cannot authenticate the client.</summary>
    [Theory]
    [MemberData(nameof(Protocols))]
    public async Task On_windows_an_ephemeral_key_cannot_authenticate_the_client(SslProtocols protocol)
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Windows (Schannel) only.");
        }

        using var key = IdentityStore.NewKey();
        var request = new CertificateRequest("CN=agent.example.test", key, HashAlgorithmName.SHA384);
        using var issued = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        using var ephemeral = X509CertificateLoader.LoadPkcs12(issued.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.EphemeralKeySet);
        await Assert.ThrowsAnyAsync<Exception>(() => Handshake(ephemeral, protocol));
    }

    [Fact]
    public async Task An_oversized_CA_answer_is_refused_while_the_server_is_not_authenticated()
    {
        using var serverCert = ServerCertificate();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var options = new AgentOptions
        {
            ServerUrl = $"https://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}",
            CaFingerprint = "sha256:" + new string('a', 64),
        };
        var fetch = ServerConnection.FetchPinnedCaAsync(options, TestContext.Current.CancellationToken);
        using var tcp = await listener.AcceptTcpClientAsync(TestContext.Current.CancellationToken);
        await using var tls = new SslStream(tcp.GetStream());
        await tls.AuthenticateAsServerAsync(serverCert);
        _ = await tls.ReadAsync(new byte[4096], TestContext.Current.CancellationToken);
        try
        {
            // No Content-Length: the size shows only while reading.
            await tls.WriteAsync("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"u8.ToArray(), TestContext.Current.CancellationToken);
            await tls.WriteAsync(new byte[ServerConnection.MaxCaBytes + 1], TestContext.Current.CancellationToken);
            await tls.FlushAsync(TestContext.Current.CancellationToken);
        }
        catch (IOException)
        {
            // The agent may hang up before everything is sent.
        }

        // Refused on its size, without waiting for the end of the answer.
        await Assert.ThrowsAsync<HttpRequestException>(() => fetch);
    }

    private static X509Certificate2 ServerCertificate()
    {
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var serverRequest = new CertificateRequest("CN=localhost", serverKey, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        serverRequest.CertificateExtensions.Add(san.Build());
        serverRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        using var serverEphemeral = serverRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(serverEphemeral.Export(X509ContentType.Pkcs12), null);
    }

    private static async Task Handshake(X509Certificate2 client, SslProtocols protocol)
    {
        using var serverCert = ServerCertificate();

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var token = TestContext.Current.CancellationToken;
            var server = Task.Run(async () =>
            {
                using var tcp = await listener.AcceptTcpClientAsync(token);
                await using var ssl = new SslStream(tcp.GetStream());
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = serverCert,
                    ClientCertificateRequired = true,
                    EnabledSslProtocols = protocol,
                    RemoteCertificateValidationCallback = (_, cert, _, _) => cert is not null,
                }, token);

                // A byte each way, so that a TLS 1.3 handshake is complete on both sides.
                var buffer = new byte[1];
                await ssl.ReadExactlyAsync(buffer, token);
                await ssl.WriteAsync(buffer, token);
                return ssl.RemoteCertificate?.GetCertHashString();
            }, token);

            var ct = token;
            using var tcpClient = new TcpClient();
            await tcpClient.ConnectAsync(IPAddress.Loopback, port, ct);
            await using var sslClient = new SslStream(tcpClient.GetStream());
            await sslClient.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                EnabledSslProtocols = protocol,
                ClientCertificates = [client],
                LocalCertificateSelectionCallback = (_, _, _, _, _) => client,
                RemoteCertificateValidationCallback = (_, cert, _, _) => cert?.GetCertHashString() == serverCert.Thumbprint,
            }, ct);
            await sslClient.WriteAsync(new byte[] { 1 }, ct);
            await sslClient.ReadExactlyAsync(new byte[1], ct);

            Assert.Equal(client.Thumbprint, await server.WaitAsync(TimeSpan.FromSeconds(30), ct));
        }
        finally
        {
            listener.Stop();
        }
    }
}
