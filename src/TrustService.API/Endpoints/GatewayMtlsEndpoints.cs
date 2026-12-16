using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using TrustService.Application;
using TrustService.Domain;

namespace TrustService.API.Endpoints;

public sealed class GatewayMtlsReplayCache
{
    private readonly Dictionary<string, DateTimeOffset> used = new();
    public bool Consume(string nonce, DateTimeOffset now)
    {
        lock (used)
        {
            foreach (var key in used.Where(p => p.Value <= now).Select(p => p.Key).ToArray()) used.Remove(key);
            if (used.Count >= 10000 || used.ContainsKey(nonce)) return false;
            used.Add(nonce, now.AddSeconds(90)); return true;
        }
    }
}
public sealed record GatewayMtlsProof(string CertificateBase64, long Timestamp, string Nonce, string Mac);
public static class GatewayMtlsEndpoints
{
    public static void MapGatewayMtls(this WebApplication app)
    {
        app.MapPost("/internal/auth/gateway-mtls", async (GatewayMtlsProof proof, HttpContext context,
            IConfiguration configuration, GatewayMtlsReplayCache replay, IActorsDirectory actors, ITokenIssuer tokens, CancellationToken ct) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            if (!app.Environment.IsDevelopment() || !configuration.GetValue<bool>("GatewayMtls:Enabled") ||
                !configuration.GetValue<bool>("DevelopmentCertificate:Enabled")) return Results.NotFound();
            if (!context.Request.IsHttps && !configuration.GetValue<bool>("GatewayMtls:AllowHttpInDevelopment")) return Results.StatusCode(403);
            var secret = configuration["GatewayMtls:ServiceSecret"];
            if (secret is null || secret.Length < 32) return Results.Problem(statusCode: 503);
            var now = DateTimeOffset.UtcNow;
            if (proof.Timestamp < now.ToUnixTimeSeconds() - 30 || proof.Timestamp > now.ToUnixTimeSeconds() + 30 ||
                proof.Nonce is not { Length: 64 } || !proof.Nonce.All(Uri.IsHexDigit) ||
                proof.CertificateBase64 is not { Length: > 0 and < 16384 } || proof.Mac is not { Length: > 0 and < 128 }) return Results.Unauthorized();
            try
            {
                var message = "TrustService.Mtls.v1\n" + proof.Timestamp + "\n" + proof.Nonce + "\n" + proof.CertificateBase64;
                if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(proof.Mac),
                    HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(message))) ||
                    !replay.Consume(proof.Nonce, now)) return Results.Unauthorized();
                using var cert = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(proof.CertificateBase64));
                using var root = X509CertificateLoader.LoadCertificateFromFile(configuration["DevelopmentCertificate:RootCertificatePath"]!);
                using var chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(root);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // Development only; no CA revocation service.
                chain.ChainPolicy.DisableCertificateDownloads = true;
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
                chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
                var usage = cert.Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault();
                var basic = cert.Extensions.OfType<X509BasicConstraintsExtension>().SingleOrDefault();
                if (usage is null || !usage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature) || basic is null || basic.CertificateAuthority ||
                    !chain.Build(cert)) return Results.Unauthorized();
                var identity = new CertificateIdentity(cert.Issuer, cert.SerialNumber, Convert.ToHexString(SHA256.HashData(cert.RawData)));
                var user = await actors.ResolveAsync(identity, ct);
                if (user is null || !user.Active || !user.ActorActive) return Results.Unauthorized();
                return Results.Ok(tokens.Issue(user));
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
            { return Results.Unauthorized(); }
        }).AllowAnonymous().RequireRateLimiting("auth"); // The signed gateway proof is the credential, not an end-user JWT.
    }
}
