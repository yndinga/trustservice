using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ApiGateway.Services;

// The certificate comes only from the TLS connection, never from a request body or forwarded header.
public sealed class GatewayCertificateLogin(HttpClient http, IConfiguration config, IHostEnvironment environment)
{
    public async Task<IResult> LoginAsync(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (!environment.IsDevelopment() || !config.GetValue<bool>("GatewayCertificateLogin:Enabled"))
            return Results.Problem(statusCode: 503, title: "Parcours de développement non activé.");
        if (!context.Request.IsHttps) return Results.BadRequest(new { message = "HTTPS et certificat client requis." });
        var certificate = await context.Connection.GetClientCertificateAsync(context.RequestAborted);
        if (certificate is null) return Results.BadRequest(new { message = "Certificat client requis." });
        var secret = config["GatewayCertificateLogin:ServiceSecret"];
        if (secret is null || secret.Length < 32 || !Uri.TryCreate(config["GatewayCertificateLogin:TrustServiceUrl"], UriKind.Absolute, out var server) ||
            server.UserInfo.Length != 0 || server.Query.Length != 0 || server.Fragment.Length != 0 ||
            (server.Scheme != "https" && !(server.Scheme == "http" && config.GetValue<bool>("GatewayCertificateLogin:AllowHttpInDevelopment"))))
            return Results.Problem(statusCode: 503, title: "Délégation TrustService non configurée.");
        var cert = Convert.ToBase64String(certificate.RawData);
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var message = "TrustService.Mtls.v1\n" + timestamp + "\n" + nonce + "\n" + cert;
        var mac = Convert.ToBase64String(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(message)));
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            using var request = new HttpRequestMessage(HttpMethod.Post, server.AbsoluteUri.TrimEnd('/') + "/internal/auth/gateway-mtls") {
                Content = JsonContent.Create(new { certificateBase64 = cert, timestamp, nonce, mac })
            };
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (response.StatusCode == System.Net.HttpStatusCode.Unauthorized) return Results.Unauthorized();
            if (!response.IsSuccessStatusCode) return Results.Problem(statusCode: 503, title: "Authentification TrustService indisponible.");
            // Small, bounded response. Never log the access token.
            using var input = await response.Content.ReadAsStreamAsync(timeout.Token);
            using var output = new MemoryStream(); var buffer = new byte[4096]; int count;
            while ((count = await input.ReadAsync(buffer, timeout.Token)) != 0) {
                if (output.Length + count > 32768) return Results.Problem(statusCode: 503);
                output.Write(buffer, 0, count);
            }
            using var json = JsonDocument.Parse(output.ToArray());
            var token = json.RootElement.GetProperty("accessToken").GetString();
            var expires = json.RootElement.GetProperty("expiresAt").GetDateTimeOffset();
            if (string.IsNullOrWhiteSpace(token)) return Results.Problem(statusCode: 503);
            return Results.Ok(new { accessToken = token, tokenType = "Bearer", expiresInSeconds = Math.Max(0, (int)(expires - DateTimeOffset.UtcNow).TotalSeconds) });
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or InvalidOperationException ||
            (ex is OperationCanceledException && !context.RequestAborted.IsCancellationRequested))
        { return Results.Problem(statusCode: 503, title: "Authentification TrustService indisponible."); }
    }
}
