using Microsoft.AspNetCore.Components;

namespace EasyCert.Web.Components.Account;

internal sealed class IdentityRedirectManager(NavigationManager navigationManager)
{
    public void RedirectTo(string? uri)
    {
        // Only paths inside the portal: anything else (another site, "//host", "/\\host", a scheme, control
        // characters) goes to the dashboard instead.
        if (!IsLocal(uri))
        {
            uri = "";
        }

        navigationManager.NavigateTo(uri ?? "");
    }

    internal static bool IsLocal(string? uri)
        => !string.IsNullOrEmpty(uri)
            && Uri.IsWellFormedUriString(uri, UriKind.Relative)
            && !uri.StartsWith("//", StringComparison.Ordinal)
            && !uri.StartsWith("/\\", StringComparison.Ordinal)
            && !uri.Contains('\\', StringComparison.Ordinal)
            && !uri.Contains(':', StringComparison.Ordinal)
            && !uri.Any(char.IsControl);
}
