using EasyCert.Web.Data;
using EasyCert.Web.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace EasyCert.Web;

internal static class Bootstrap
{
    /// <summary>Migrates the portal database, creates the roles and the break-glass account.</summary>
    public static async Task InitializeAsync(IServiceProvider services)
    {
        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<WebDbContext>();
        await db.Database.MigrateAsync();

        var roles = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>();
        foreach (var role in new[] { Roles.Admin, Roles.Viewer })
        {
            if (!await roles.RoleExistsAsync(role))
            {
                await roles.CreateAsync(new IdentityRole(role));
            }
        }

        var breakGlass = scope.ServiceProvider.GetRequiredService<BreakGlass>();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<PortalUser>>();
        if (await users.FindByNameAsync(breakGlass.UserName) is null)
        {
            var user = new PortalUser { UserName = breakGlass.UserName, DisplayName = "Break-glass", IsBreakGlass = true };
            await users.CreateAsync(user);
            await users.AddToRoleAsync(user, Roles.Admin);
        }

        var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger("EasyCert.Web");
        if (!await users.Users.AnyAsync(u => !u.IsBreakGlass))
        {
            logger.LogWarning("No portal users yet. Sign in with the break-glass account at /Account/BreakGlass and invite the first administrator from the Users page.");
        }
    }
}
