using EasyCert.Web.Data;
using EasyCert.Web.Services;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace EasyCert.Web.Components.Account;

/// <summary>Minimal API endpoints behind the passkey JavaScript and the logout form.</summary>
internal static class AccountEndpoints
{
    public static void MapAccountEndpoints(this IEndpointRouteBuilder endpoints)
    {
        var account = endpoints.MapGroup("/Account");

        static IResult? CheckAntiforgery(HttpContext context)
        {
            var feature = context.Features.Get<IAntiforgeryValidationFeature>();
            return feature is { IsValid: true } ? null : Results.BadRequest(feature?.Error?.Message ?? "Antiforgery validation failed.");
        }

        // Adding a passkey to the signed-in account.
        account.MapPost("/PasskeyCreationOptions", [RequireAntiforgeryToken] async (
            HttpContext context, [FromServices] UserManager<PortalUser> users, [FromServices] SignInManager<PortalUser> signIn) =>
        {
            if (CheckAntiforgery(context) is { } bad)
            {
                return bad;
            }

            var user = await users.GetUserAsync(context.User);
            if (user is null || user.IsBreakGlass)
            {
                return Results.NotFound();
            }

            return TypedResults.Content(await signIn.MakePasskeyCreationOptionsAsync(new() { Id = user.Id, Name = user.UserName!, DisplayName = user.DisplayName }), "application/json");
        }).RequireAuthorization();

        // Registering the first passkey from an invitation link (not signed in yet).
        account.MapPost("/InvitePasskeyCreationOptions", [RequireAntiforgeryToken] async (
            HttpContext context, [FromQuery] string invite, [FromServices] Invitations invitations, [FromServices] SignInManager<PortalUser> signIn) =>
        {
            if (CheckAntiforgery(context) is { } bad)
            {
                return bad;
            }

            var user = await invitations.FindAsync(invite);
            if (user is null)
            {
                return Results.NotFound("The invitation is invalid or expired.");
            }

            return TypedResults.Content(await signIn.MakePasskeyCreationOptionsAsync(new() { Id = user.Id, Name = user.UserName!, DisplayName = user.DisplayName }), "application/json");
        });

        account.MapPost("/PasskeyRequestOptions", [RequireAntiforgeryToken] async (
            HttpContext context, [FromServices] SignInManager<PortalUser> signIn) =>
        {
            if (CheckAntiforgery(context) is { } bad)
            {
                return bad;
            }

            // Always the same answer, whatever the caller types: discoverable passkeys need no user name, and
            // options built for a given user (its credential IDs) would reveal whether that user exists.
            return TypedResults.Content(await signIn.MakePasskeyRequestOptionsAsync(null), "application/json");
        });

        account.MapPost("/Logout", async ([FromServices] SignInManager<PortalUser> signIn) =>
        {
            await signIn.SignOutAsync();
            return TypedResults.LocalRedirect("~/Account/Login");
        });
    }
}
