using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;
using TrustService.Infrastructure.Actors;
using TrustService.Infrastructure.PKBox;

namespace TrustService.API.Endpoints;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record CertificateRegistration(string CertificateBase64, Guid UserId, Guid ActorId, Guid OrganisationId);

public static class CertificateRegistryEndpoints
{
    private static IResult? Guard(HttpContext context, WebApplication app, CertificateRegistryOptions options)
    {
        context.Response.Headers.CacheControl = "no-store";
        if (!app.Environment.IsDevelopment() || !options.Enabled) return Results.NotFound();
        if (!context.Request.IsHttps && !options.AllowHttpInDevelopment) return Results.StatusCode(403);
        var header = context.Request.Headers.Authorization.ToString();
        if (!header.StartsWith("Service ", StringComparison.Ordinal) || header.Length is < 39 or > 264 ||
            options.ManagementToken.Length < 32 || !CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(header[8..]), Encoding.UTF8.GetBytes(options.ManagementToken))) return Results.Unauthorized();
        return null;
    }

    public static void MapCertificateRegistry(this WebApplication app)
    {
        var group = app.MapGroup("/api/development-certificates").AllowAnonymous().RequireRateLimiting("certificate-management");
        group.MapPost("", async (HttpContext context, CertificateRegistry registry, IOptions<CertificateRegistryOptions> options,
            IOptions<DevelopmentCertificateOptions> trust, IOptions<CertificateUserOptions> legacy,
            UsersGatewayClient users, ActorStatusGatewayClient actors, CancellationToken ct) =>
        {
            if (Guard(context, app, options.Value) is { } denied) return denied;
            if (!trust.Value.Enabled) return Results.NotFound();
            if (!context.Request.HasJsonContentType()) return Results.StatusCode(415);
            try
            {
                using var buffer = new MemoryStream();
                var bytes = new byte[4096]; int count;
                while ((count = await context.Request.Body.ReadAsync(bytes, ct)) != 0)
                {
                    if (buffer.Length + count > 32768) return Results.StatusCode(413);
                    buffer.Write(bytes, 0, count);
                }
                var request = JsonSerializer.Deserialize<CertificateRegistration>(buffer.ToArray(), new JsonSerializerOptions(JsonSerializerDefaults.Web));
                if (request is null || request.CertificateBase64 is not { Length: > 0 and < 16384 } ||
                    request.UserId == Guid.Empty || request.ActorId == Guid.Empty || request.OrganisationId == Guid.Empty) return Results.BadRequest();
                using var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(request.CertificateBase64));
                using var key = certificate.GetRSAPublicKey();
                var usage = certificate.Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault();
                var basic = certificate.Extensions.OfType<X509BasicConstraintsExtension>().SingleOrDefault();
                if (certificate.HasPrivateKey || key is null || key.KeySize < 2048 || usage is null || basic is null || basic.CertificateAuthority ||
                    !usage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature) || !DevelopmentCertificateTrust.IsTrustedClient(certificate, trust.Value)) return Results.BadRequest(new { message = "Certificat utilisateur de test non reconnu." });
                var binding = new CertificateUserBinding(request.UserId, request.ActorId, request.OrganisationId);
                var fingerprint = Convert.ToHexString(SHA256.HashData(certificate.RawData));
                if (legacy.Value.Bindings.Any(p => string.Equals(p.Key, fingerprint, StringComparison.OrdinalIgnoreCase) && p.Value != binding)) return Results.Conflict();
                var user = await users.FindByIdAsync(request.UserId, ct);
                if (user is null || !user.Active || user.OrganisationId != request.OrganisationId || !await actors.IsActiveAsync(request.ActorId, ct))
                    return Results.BadRequest(new { message = "Utilisateur, organisation ou acteur non valide ou inactif." });
                var expires = new DateTimeOffset(certificate.NotAfter.ToUniversalTime());
                if (!registry.Register(new(fingerprint, binding, Convert.ToBase64String(certificate.RawData), expires, false))) return Results.Conflict();
                return Results.Ok(new { fingerprint, request.UserId, request.ActorId, request.OrganisationId, expiresAt = expires });
            }
            catch (Exception ex) when (ex is JsonException or FormatException or CryptographicException or ArgumentException)
            { return Results.BadRequest(new { message = "Certificat public ou association invalide." }); }
        });
        group.MapGet("/{fingerprint}", (string fingerprint, HttpContext context, CertificateRegistry registry, IOptions<CertificateRegistryOptions> options) =>
        {
            if (Guard(context, app, options.Value) is { } denied) return denied;
            if (!ValidFingerprint(fingerprint)) return Results.BadRequest();
            var record = registry.Find(fingerprint);
            return record is null ? Results.NotFound() : Results.Ok(new { record.Fingerprint, record.Binding, record.ExpiresAt, record.Revoked });
        });
        group.MapDelete("/{fingerprint}", (string fingerprint, HttpContext context, CertificateRegistry registry, IOptions<CertificateRegistryOptions> options) =>
        {
            if (Guard(context, app, options.Value) is { } denied) return denied;
            if (!ValidFingerprint(fingerprint)) return Results.BadRequest();
            return registry.Revoke(fingerprint) ? Results.NoContent() : Results.NotFound();
        });
    }
    private static bool ValidFingerprint(string value) => value.Length == 64 && value.All(Uri.IsHexDigit);
}
