using System.Security.Claims;
using EasyCert.Web.Components.Account;
using EasyCert.Web.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace EasyCert.Web.Services;

/// <summary>
/// Checks, against the database and at the moment of a change, that the signed-in user still exists, that
/// their session is still valid (security stamp) and that they are still an administrator. A page opened
/// before the user was removed, demoted or had their password replaced cannot make changes any more.
/// </summary>
public sealed class AdminCheck(IServiceScopeFactory scopes, IOptions<IdentityOptions> options)
{
    public async Task<bool> IsAdminNowAsync(ClaimsPrincipal principal)
    {
        if (principal.Identity?.IsAuthenticated != true)
        {
            return false;
        }

        // A new scope, so the user is read from the database and not from a cached context.
        await using var scope = scopes.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<PortalUser>>();
        if (!await IdentityRevalidatingAuthenticationStateProvider.IsCurrentAsync(users, principal, options.Value))
        {
            return false;
        }

        var user = await users.GetUserAsync(principal);
        return user is not null && await users.IsInRoleAsync(user, Roles.Admin);
    }
}
