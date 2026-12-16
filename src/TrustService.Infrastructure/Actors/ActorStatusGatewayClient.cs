using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using TrustService.Application;
namespace TrustService.Infrastructure.Actors;
public sealed class ActorStatusGatewayClient(HttpClient http, IOptions<ActorsGatewayOptions> options, IHostEnvironment environment) {
    public async Task<bool> IsActiveAsync(Guid id, CancellationToken ct) {
        var config = options.Value;
        if (id == Guid.Empty || !Uri.TryCreate(config.GatewayUrl, UriKind.Absolute, out var gateway) ||
            gateway.UserInfo.Length != 0 || gateway.Query.Length != 0 || gateway.Fragment.Length != 0 ||
            (gateway.Scheme != "https" && !(gateway.Scheme == "http" && environment.IsDevelopment() && config.AllowHttpInDevelopment)) ||
            config.ServiceAuthenticationScheme is not ("Bearer" or "Service") || string.IsNullOrWhiteSpace(config.ServiceBearerToken) ||
            config.TimeoutSeconds is < 1 or > 60 || string.IsNullOrWhiteSpace(config.ActorsPath) ||
            config.ActorsPath.Contains(':') || config.ActorsPath.Contains('?') || config.ActorsPath.Contains('#') ||
            config.ActorsPath.Contains('\\') || config.ActorsPath.Split('/').Any(p => p is "." or ".."))
            throw new IntegrationUnavailableException("Contrat de contrôle acteur non configuré.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(config.TimeoutSeconds));
        try {
            using var request = new HttpRequestMessage(HttpMethod.Get, gateway.AbsoluteUri.TrimEnd('/') + "/" + config.ActorsPath.Trim('/') + "/" + id);
            request.Headers.Authorization = new AuthenticationHeaderValue(config.ServiceAuthenticationScheme, config.ServiceBearerToken);
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (response.StatusCode == HttpStatusCode.NotFound) return false;
            if (!response.IsSuccessStatusCode) throw new IntegrationUnavailableException("Contrôle acteur indisponible.");
            using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
            using var output = new MemoryStream(); var buffer = new byte[4096]; int count;
            while ((count = await stream.ReadAsync(buffer, timeout.Token)) != 0) {
                if (output.Length + count > 65536) throw new IntegrationUnavailableException("Réponse acteur trop volumineuse.");
                output.Write(buffer, 0, count);
            }
            using var document = JsonDocument.Parse(output.ToArray()); var root = document.RootElement;
            if (!root.TryGetProperty("succeeded", out var success) || success.ValueKind != JsonValueKind.True ||
                !root.TryGetProperty("data", out var data) || data.ValueKind != JsonValueKind.Object ||
                !data.TryGetProperty("acteur", out var actor) || actor.ValueKind != JsonValueKind.Object ||
                !actor.TryGetProperty("id", out var actorId) || !actorId.TryGetGuid(out var actualId) || actualId != id ||
                !actor.TryGetProperty("actif", out var active) || active.ValueKind != JsonValueKind.String || active.GetString() is not ("Oui" or "Non"))
                throw new IntegrationUnavailableException("Contrat acteur attendu : succeeded, data.acteur.id et data.acteur.actif (Oui/Non).");
            return active.GetString() == "Oui";
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException or InvalidOperationException ||
            (ex is OperationCanceledException && !ct.IsCancellationRequested)) {
            throw new IntegrationUnavailableException("Contrôle acteur indisponible ou réponse invalide.");
        }
    }
}
