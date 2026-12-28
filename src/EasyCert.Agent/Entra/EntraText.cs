namespace EasyCert.Agent.Entra;

/// <summary>Texts about the Microsoft Entra ID connection, shared by the window and the console.</summary>
public static class EntraText
{
    public const string SetupHelp =
        """
        CONNECT THE AGENT TO MICROSOFT ENTRA ID (BETA)

        Application proxy apps with a custom domain need their TLS certificate uploaded by
        hand: Entra does not renew it. The agent can upload each new version for you.

        The agent signs in as an app registration of its own, with a certificate. Its
        private key is created on this server and never leaves it: the EasyCert server
        never gets any access to Entra ID.

        1. Entra admin center > App registrations > New registration, for example
           "EasyCert agent - SERVER". Accounts in this organizational directory only,
           no redirect URI.

        2. From its Overview copy the Application (client) ID, the Object ID and the
           Directory (tenant) ID, and enter them in the agent.

        3. Create the sign-in certificate in the agent (valid 5 years; the agent adds a
           new one by itself 60 days before it expires). Upload the .cer file:
           app registration > Certificates & secrets > Certificates > Upload certificate.

        4. API permissions > Add a permission > Microsoft Graph > Application permissions >
           Application.ReadWrite.OwnedBy, then Grant admin consent.

        5. Make the agent's app an OWNER of the app registration of each application
           proxy app it manages. The admin center lists only users as owners, so use
           Microsoft Graph PowerShell, as an Application Administrator:

             Connect-MgGraph -Scopes Application.ReadWrite.All
             $agent = Get-MgServicePrincipal -Filter "appId eq '<agent Application (client) ID>'"
             New-MgApplicationOwnerByRef -ApplicationId '<Object ID of the proxy app registration>' `
               -BodyParameter @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$($agent.Id)" }

           Simpler but much broader: Application.ReadWrite.All instead of OwnedBy, with no
           owners to add; the agent could then change every application of the tenant.

        6. Test the connection in the agent. Then give a certificate the destination
           "Entra application proxy (beta)" and list its apps, by the Object ID or the
           Application (client) ID of their app registration (App registrations, not
           Enterprise applications).

        The agent uploads the certificate only to apps whose external URL it covers, and
        only when it changed. This server needs HTTPS access to login.microsoftonline.com
        and graph.microsoft.com. Application proxy is managed through the Microsoft Graph
        beta endpoint, which Microsoft may change.
        """;

    /// <summary>One line on the sign-in certificate: thumbprint and expiry, or what is missing.</summary>
    public static string SignInStatus(EntraCredentialStore store)
    {
        var state = store.LoadState();
        using var cert = store.LoadCurrent();
        if (cert is null)
        {
            return state.Current is null ? "no sign-in certificate yet" : $"the sign-in certificate {state.Current} is missing on this server: create a new one";
        }

        var text = $"sign-in certificate {cert.Thumbprint}, valid until {cert.NotAfter:yyyy-MM-dd}";
        if (state.LastRenewalError is { Length: > 0 } error)
        {
            text += $"; last renewal failed: {error}";
        }

        if (state.LastRemovalError is { Length: > 0 } removal)
        {
            text += $"; {removal}";
        }

        return text;
    }
}
