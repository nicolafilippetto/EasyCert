using EasyCert.Web.Data;
using EasyCert.Web.Services;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;

namespace EasyCert.Web.Components.Shared;

/// <summary>
/// Base class for portal pages: loads data from the core, shows errors, and gates every change on the
/// Admin role. The check runs on the server inside the circuit, so it cannot be bypassed from the browser,
/// and it is repeated against the database before each change, so a page opened before the user was removed
/// or demoted cannot change anything.
/// </summary>
public abstract class PortalPage : ComponentBase
{
    [CascadingParameter] protected Task<AuthenticationState>? AuthState { get; set; }

    [Inject] protected CoreApiClient Core { get; set; } = default!;

    [Inject] private AdminCheck AdminCheck { get; set; } = default!;

    protected bool IsAdmin { get; private set; }

    protected bool Loaded { get; private set; }

    protected bool Busy { get; private set; }

    protected string? Error { get; set; }

    protected string? Notice { get; set; }

    protected override async Task OnInitializedAsync()
    {
        if (AuthState is not null)
        {
            IsAdmin = (await AuthState).User.IsInRole(Roles.Admin);
        }

        await ReloadAsync();
    }

    protected virtual Task LoadAsync() => Task.CompletedTask;

    protected async Task ReloadAsync()
    {
        try
        {
            await LoadAsync();
            Loaded = true;
        }
        catch (CoreApiException ex)
        {
            Error = ex.Message;
        }
        catch (HttpRequestException ex)
        {
            Error = $"The core service is unreachable: {ex.Message}";
        }
        catch (TaskCanceledException)
        {
            Error = "The core service did not answer in time.";
        }
    }

    /// <summary>Runs a change (Admin only), shows the outcome and reloads the page data (unless told not to).</summary>
    protected async Task<bool> ActAsync(Func<Task> action, string? success = null, bool reload = true)
    {
        if (!IsAdmin)
        {
            Error = "Only administrators can make changes.";
            return false;
        }

        if (AuthState is null || !await AdminCheck.IsAdminNowAsync((await AuthState).User))
        {
            IsAdmin = false;
            Error = "Your session is no longer valid or you are no longer an administrator: sign in again.";
            return false;
        }

        Busy = true;
        Error = null;
        Notice = null;
        try
        {
            await action();
            Notice = success;
            if (reload)
            {
                await ReloadAsync();
            }

            return true;
        }
        catch (CoreApiException ex)
        {
            Error = ex.Message;
        }
        catch (HttpRequestException ex)
        {
            Error = $"The core service is unreachable: {ex.Message}";
        }
        catch (TaskCanceledException)
        {
            Error = "The core service did not answer in time.";
        }
        finally
        {
            Busy = false;
        }

        return false;
    }
}
