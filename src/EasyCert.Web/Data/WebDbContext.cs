using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace EasyCert.Web.Data;

public sealed class PortalUser : IdentityUser
{
    public string DisplayName { get; set; } = "";

    /// <summary>The emergency account: password sign-in only, every use is alerted.</summary>
    public bool IsBreakGlass { get; set; }

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>SHA-256 of the pending invitation secret (used once to register the first passkey).</summary>
    public string? InviteHash { get; set; }

    public DateTimeOffset? InviteExpiresAt { get; set; }

    public DateTimeOffset? LastSignInAt { get; set; }
}

public sealed class WebDbContext(DbContextOptions<WebDbContext> options) : IdentityDbContext<PortalUser>(options);

public static class Roles
{
    public const string Admin = "Admin";
    public const string Viewer = "Viewer";
}
