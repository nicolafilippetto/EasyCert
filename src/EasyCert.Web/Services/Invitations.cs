using System.Security.Cryptography;
using System.Text;
using EasyCert.Web.Data;
using Microsoft.AspNetCore.Identity;

namespace EasyCert.Web.Services;

/// <summary>Single-use invitation links: the only way to attach a first passkey to an account.</summary>
public sealed class Invitations(UserManager<PortalUser> users)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(48);

    public static string Hash(string secret) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));

    /// <summary>Creates (or renews) an invitation and returns the secret to put in the link.</summary>
    public async Task<string> IssueAsync(PortalUser user)
    {
        var secret = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24));
        user.InviteHash = Hash(secret);
        user.InviteExpiresAt = DateTimeOffset.UtcNow + Lifetime;
        await users.UpdateAsync(user);
        return $"{user.Id}.{secret}";
    }

    public async Task<PortalUser?> FindAsync(string? token)
    {
        if (string.IsNullOrEmpty(token) || token.Split('.') is not [var id, var secret])
        {
            return null;
        }

        var user = await users.FindByIdAsync(id);
        if (user?.InviteHash is null || user.InviteExpiresAt < DateTimeOffset.UtcNow || user.IsBreakGlass)
        {
            return null;
        }

        return CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Hash(secret)), Encoding.ASCII.GetBytes(user.InviteHash)) ? user : null;
    }

    public async Task CompleteAsync(PortalUser user)
    {
        user.InviteHash = null;
        user.InviteExpiresAt = null;
        await users.UpdateAsync(user);
    }
}
