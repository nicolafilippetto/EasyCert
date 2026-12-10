namespace EasyCert.Contracts;

/// <summary>
/// "dotnet app.dll healthcheck [url]": used as the container health check, because the chiseled
/// runtime images have no shell or curl.
/// </summary>
public static class HealthCheck
{
    public static bool IsRequested(string[] args) => args is ["healthcheck", ..];

    public static async Task<int> RunAsync(string[] args, string defaultUrl)
    {
        var url = args.Length > 1 ? args[1] : defaultUrl;
        try
        {
            using var handler = new HttpClientHandler
            {
                UseProxy = false,
                // Loopback only: the portal certificate may be self-signed or issued for another name.
                ServerCertificateCustomValidationCallback = (request, _, _, _) => request.RequestUri is { IsLoopback: true },
            };
            using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
            using var response = await http.GetAsync(new Uri(url)).ConfigureAwait(false);
            return response.IsSuccessStatusCode ? 0 : 1;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UriFormatException)
        {
            await Console.Error.WriteLineAsync($"Unhealthy: {ex.Message}").ConfigureAwait(false);
            return 1;
        }
    }
}
