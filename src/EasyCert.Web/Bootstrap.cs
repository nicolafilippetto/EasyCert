using EasyCert.Web.Data;
using EasyCert.Web.Services;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace EasyCert.Web;

internal static class Bootstrap
{
    /// <summary>Migrates the portal database, creates the roles and the break-glass account, prepares the first-run setup.</summary>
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

        var options = scope.ServiceProvider.GetRequiredService<Microsoft.Extensions.Options.IOptions<WebOptions>>().Value;
        await scope.ServiceProvider.GetRequiredService<FirstRunSetup>().InitializeAsync(db, options.PublicBaseUrl());
    }
}
