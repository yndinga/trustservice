using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Net.Http.Headers;

namespace ApiGateway.Services;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record FileCertificateProof(string ChallengeId, string Response);

// Only a public certificate and a signed, single-use challenge pass through this proxy.
public sealed class GatewayFileCertificateLogin(HttpClient http, IConfiguration config, IHostEnvironment environment)
{
    public async Task<IResult> ForwardAsync(HttpContext context, bool login)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (!environment.IsDevelopment() || !config.GetValue<bool>("GatewayCertificateLogin:Enabled"))
            return Results.NotFound();
        if (!context.Request.IsHttps) return Results.BadRequest(new { message = "HTTPS requis." });
        if (!Uri.TryCreate(config["GatewayCertificateLogin:TrustServiceUrl"], UriKind.Absolute, out var server) ||
            server.UserInfo.Length != 0 || server.Query.Length != 0 || server.Fragment.Length != 0 ||
            (server.Scheme != "https" && !(server.Scheme == "http" && config.GetValue<bool>("GatewayCertificateLogin:AllowHttpInDevelopment"))))
            return Results.Problem(statusCode: 503, title: "TrustService non configuré.");
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            timeout.CancelAfter(TimeSpan.FromSeconds(20));
            FileCertificateProof? proof = null;
            if (login)
            {
                if (!context.Request.HasJsonContentType()) return Results.StatusCode(415);
                var bytes = await ReadBoundedAsync(context.Request.Body, 49152, timeout.Token);
                if (bytes is null) return Results.StatusCode(413);
                proof = JsonSerializer.Deserialize<FileCertificateProof>(bytes, new JsonSerializerOptions(JsonSerializerDefaults.Web));
                if (proof is null || proof.ChallengeId is not { Length: 64 } || !proof.ChallengeId.All(Uri.IsHexDigit) ||
                    proof.Response is not { Length: > 0 and <= 32768 }) return Results.BadRequest();
            }
            using var request = new HttpRequestMessage(HttpMethod.Post, server.AbsoluteUri.TrimEnd('/') +
                (login ? "/api/auth/login" : "/api/auth/challenge"));
            if (login) request.Content = JsonContent.Create(proof);
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (response.StatusCode == HttpStatusCode.Unauthorized) return Results.Unauthorized();
            if (response.StatusCode == HttpStatusCode.BadRequest) return Results.BadRequest();
            if ((int)response.StatusCode == 429) return Results.StatusCode(429);
            if (!response.IsSuccessStatusCode) return Results.Problem(statusCode: 503, title: "Authentification TrustService indisponible.");
            using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
            var data = await ReadBoundedAsync(stream, 32768, timeout.Token);
            if (data is null) return Results.Problem(statusCode: 503);
            using var json = JsonDocument.Parse(data);
            var value = json.RootElement;
            if (!login)
            {
                var id = value.GetProperty("id").GetString();
                var payload = value.GetProperty("payload").GetString();
                var expires = value.GetProperty("expiresAt").GetDateTimeOffset();
                if (id is not { Length: 64 } || payload is not { Length: > 0 and <= 1024 } || expires <= DateTimeOffset.UtcNow)
                    return Results.Problem(statusCode: 503);
                return Results.Ok(new { id, payload, expiresAt = expires });
            }
            var token = value.GetProperty("accessToken").GetString();
            var expiry = value.GetProperty("expiresAt").GetDateTimeOffset();
            if (string.IsNullOrWhiteSpace(token) || expiry <= DateTimeOffset.UtcNow) return Results.Problem(statusCode: 503);
            return Results.Ok(new { accessToken = token, tokenType = "Bearer", expiresInSeconds = (int)(expiry - DateTimeOffset.UtcNow).TotalSeconds });
        }
        catch (Exception ex) when (ex is JsonException) { return Results.BadRequest(); }
        catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or KeyNotFoundException or FormatException ||
            (ex is OperationCanceledException && !context.RequestAborted.IsCancellationRequested))
        { return Results.Problem(statusCode: 503, title: "Authentification TrustService indisponible."); }
    }

    public async Task<IResult> RegistryAsync(HttpContext context, string? fingerprint = null)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (!environment.IsDevelopment() || !config.GetValue<bool>("GatewayCertificateLogin:Enabled")) return Results.NotFound();
        if (!context.Request.IsHttps) return Results.BadRequest();
        if (!AuthenticationHeaderValue.TryParse(context.Request.Headers.Authorization.ToString(), out var authorization) ||
            authorization.Scheme != "Service" || authorization.Parameter is not { Length: >= 32 and <= 256 }) return Results.Unauthorized();
        if (fingerprint is not null && (fingerprint.Length != 64 || !fingerprint.All(Uri.IsHexDigit))) return Results.BadRequest();
        if (!Uri.TryCreate(config["GatewayCertificateLogin:TrustServiceUrl"], UriKind.Absolute, out var server) ||
            server.UserInfo.Length != 0 || server.Query.Length != 0 || server.Fragment.Length != 0 ||
            (server.Scheme != "https" && !(server.Scheme == "http" && config.GetValue<bool>("GatewayCertificateLogin:AllowHttpInDevelopment"))))
            return Results.Problem(statusCode: 503);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            timeout.CancelAfter(TimeSpan.FromSeconds(25));
            using var request = new HttpRequestMessage(new HttpMethod(context.Request.Method),
                server.AbsoluteUri.TrimEnd('/') + "/api/development-certificates" + (fingerprint is null ? "" : "/" + fingerprint));
            request.Headers.Authorization = authorization;
            if (HttpMethods.IsPost(context.Request.Method))
            {
                if (!context.Request.HasJsonContentType()) return Results.StatusCode(415);
                var body = await ReadBoundedAsync(context.Request.Body, 32768, timeout.Token);
                if (body is null) return Results.StatusCode(413);
                request.Content = new ByteArrayContent(body);
                request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            }
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (response.StatusCode == HttpStatusCode.NoContent) return Results.NoContent();
            if (!response.IsSuccessStatusCode)
                return (int)response.StatusCode is 400 or 401 or 403 or 404 or 409 or 413 or 429
                    ? Results.StatusCode((int)response.StatusCode) : Results.Problem(statusCode: 503);
            using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
            var data = await ReadBoundedAsync(stream, 32768, timeout.Token);
            if (data is null) return Results.Problem(statusCode: 503);
            using var json = JsonDocument.Parse(data);
            return Results.Json(json.RootElement.Clone());
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException ||
            (ex is OperationCanceledException && !context.RequestAborted.IsCancellationRequested))
        { return Results.Problem(statusCode: 503, title: "Administration des certificats indisponible."); }
    }

    private static async Task<byte[]?> ReadBoundedAsync(Stream input, int limit, CancellationToken ct)
    {
        using var output = new MemoryStream();
        var buffer = new byte[4096]; int count;
        while ((count = await input.ReadAsync(buffer, ct)) != 0)
        {
            if (output.Length + count > limit) return null;
            output.Write(buffer, 0, count);
        }
        return output.ToArray();
    }
}

public static class GatewayFileCertificateEndpoints
{
    public static void MapFileCertificateLogin(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapPost("/bff/auth/file-certificate/challenge", (HttpContext c, GatewayFileCertificateLogin proxy) => proxy.ForwardAsync(c, false)).AllowAnonymous();
        endpoints.MapPost("/bff/auth/file-certificate/login", (HttpContext c, GatewayFileCertificateLogin proxy) => proxy.ForwardAsync(c, true)).AllowAnonymous();
        endpoints.MapPost("/bff/admin/development-certificates", (HttpContext c, GatewayFileCertificateLogin proxy) => proxy.RegistryAsync(c)).AllowAnonymous();
        endpoints.MapGet("/bff/admin/development-certificates/{fingerprint}", (string fingerprint, HttpContext c, GatewayFileCertificateLogin proxy) => proxy.RegistryAsync(c, fingerprint)).AllowAnonymous();
        endpoints.MapDelete("/bff/admin/development-certificates/{fingerprint}", (string fingerprint, HttpContext c, GatewayFileCertificateLogin proxy) => proxy.RegistryAsync(c, fingerprint)).AllowAnonymous();
    }
}
