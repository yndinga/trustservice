using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Options;
using TrustService.Application;

namespace TrustService.Infrastructure.Actors;

public sealed class ActorsGatewayOptions
{
    public string GatewayUrl { get; set; } = "";
    // Configure the confirmed public route, without the downstream /api/v1 URL.
    public string UsersPath { get; set; } = "";
    public string ActorsPath { get; set; } = "";
    public string ServiceAuthenticationScheme { get; set; } = "Bearer";
    public string ServiceBearerToken { get; set; } = "";
    public int TimeoutSeconds { get; set; } = 15;
    public bool AllowHttpInDevelopment { get; set; }
}

public sealed record GatewayUser(Guid Id, Guid OrganisationId, string Code, Guid? RoleId,
    string? RoleCode, string? RoleLibelle, Dictionary<string, string> Permissions,
    string? Nom, string? Prenom, string? Actif, string? RaisonSociale = null)
{
    public bool Active => string.Equals(Actif, "Oui", StringComparison.OrdinalIgnoreCase);
    // Preserve the business vocabulary. No implicit SIGNATURE.CREATE / VERIFY grant.
    public string[] EnabledPermissions => Permissions
        .Where(p => string.Equals(p.Value, "Oui", StringComparison.OrdinalIgnoreCase))
        .Select(p => p.Key).Order(StringComparer.Ordinal).ToArray();
}

public sealed class UsersGatewayClient(HttpClient http, IOptions<ActorsGatewayOptions> options,
    Microsoft.Extensions.Hosting.IHostEnvironment environment)
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    // The caller must obtain userId from a trusted certificate binding, never from the login body.
    public async Task<GatewayUser?> FindByIdAsync(Guid userId, CancellationToken ct)
    {
        if (userId == Guid.Empty) throw new ArgumentException("Identifiant utilisateur requis.", nameof(userId));
        var config = options.Value;
        if (!Uri.TryCreate(config.GatewayUrl, UriKind.Absolute, out var gateway) ||
            !string.IsNullOrEmpty(gateway.UserInfo) || !string.IsNullOrEmpty(gateway.Query) || !string.IsNullOrEmpty(gateway.Fragment) ||
            (gateway.Scheme != "https" && !(gateway.Scheme == "http" &&
                environment.EnvironmentName == "Development" && config.AllowHttpInDevelopment)) ||
            string.IsNullOrWhiteSpace(config.UsersPath) ||
            config.UsersPath.Split('/').Any(s => s is "." or "..") ||
            config.UsersPath.Contains('\\') || config.UsersPath.Contains('?') || config.UsersPath.Contains('#') || config.UsersPath.Contains(':') ||
            config.UsersPath.StartsWith("//", StringComparison.Ordinal) ||
            string.IsNullOrWhiteSpace(config.ServiceBearerToken) || config.ServiceAuthenticationScheme is not ("Bearer" or "Service") || config.TimeoutSeconds is < 1 or > 60)
            throw new IntegrationUnavailableException("Route Gateway utilisateurs ou identité de service non configurée.");

        var endpoint = new Uri(gateway.AbsoluteUri.TrimEnd('/') + "/" + config.UsersPath.Trim('/'));
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(config.TimeoutSeconds));
        GatewayUser? found = null;
        int? expectedPages = null;
        try
        {
            // Only the supplied collection contract is used; no undocumented detail endpoint.
            for (var page = 1; page <= 100; page++)
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, endpoint.AbsoluteUri + "?pageNumber=" + page + "&pageSize=200");
                request.Headers.Authorization = new AuthenticationHeaderValue(config.ServiceAuthenticationScheme, config.ServiceBearerToken);
                using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
                if (!response.IsSuccessStatusCode) throw Unavailable();
                using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
                using var buffer = new MemoryStream();
                var chunk = new byte[8192];
                int count;
                while ((count = await stream.ReadAsync(chunk, timeout.Token)) != 0)
                {
                    if (buffer.Length + count > 2 * 1024 * 1024) throw Unavailable();
                    buffer.Write(chunk, 0, count);
                }
                var result = JsonSerializer.Deserialize<UserPage>(buffer.ToArray(), JsonOptions);
                if (result?.Items is null || result.Items.Length > 200 || result.Succeeded == false ||
                    result.TotalPages is null or < 0 or > 100 ||
                    (expectedPages.HasValue && expectedPages != result.TotalPages) ||
                    (result.TotalPages == 0 && (page != 1 || result.Items.Length != 0)) ||
                    (result.PageNumber.HasValue && result.PageNumber != page)) throw Unavailable();
                expectedPages = result.TotalPages;
                foreach (var user in result.Items)
                {
                    if (user is null || user.Id == Guid.Empty || string.IsNullOrWhiteSpace(user.Code) || user.Permissions is null)
                        throw Unavailable();
                    if (user.Id != userId) continue;
                    if (found is not null) throw Unavailable();
                    found = user;
                }
                if (page >= result.TotalPages) return found;
            }
            throw Unavailable();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException or JsonException)
        { throw Unavailable(); }
    }

    private static IntegrationUnavailableException Unavailable() => new("Référentiel utilisateurs indisponible ou réponse ambiguë.");
    private sealed record UserPage(GatewayUser[]? Items, int? TotalPages, int? PageNumber, bool? Succeeded);
}
