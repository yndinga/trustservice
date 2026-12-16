using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;

namespace ApiGateway.Services;

public static class GatewayJwtAuthentication
{
    public static void AddGatewayJwtAuthentication(this IServiceCollection services, IConfiguration configuration)
    {
        var trustEnabled = configuration.GetValue<bool>("TrustServiceJwt:Enabled");
        var trustIssuer = configuration["TrustServiceJwt:Issuer"];
        var authentication = services.AddAuthentication("Bearer").AddPolicyScheme("Bearer", "Gateway JWT", options =>
        {
            options.ForwardDefaultSelector = context =>
            {
                var header = context.Request.Headers.Authorization.ToString();
                if (trustEnabled && header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) && header.Length < 16384)
                {
                    try
                    {
                        // Untrusted issuer selects a validator only; it never grants authentication.
                        var token = new JwtSecurityTokenHandler().ReadJwtToken(header[7..]);
                        if (token.Issuer == trustIssuer) return "TrustServiceJwt";
                    }
                    catch (Exception ex) when (ex is ArgumentException or SecurityTokenException) { }
                }
                return "LegacyBearer";
            };
        }).AddJwtBearer("LegacyBearer", options =>
        {
            var issuer = configuration["Jwt:Issuer"];
            var audience = configuration["Jwt:Audience"];
            var secret = configuration["Jwt:SigningKey"];
            if (string.IsNullOrWhiteSpace(secret)) throw new InvalidOperationException("Configuration manquante: Jwt:SigningKey");
            options.TokenValidationParameters = new()
            {
                ValidateIssuer = !string.IsNullOrWhiteSpace(issuer), ValidIssuer = issuer,
                ValidateAudience = !string.IsNullOrWhiteSpace(audience), ValidAudience = audience,
                ValidateLifetime = true, RequireExpirationTime = true, ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(secret)),
                ValidAlgorithms = [SecurityAlgorithms.HmacSha256], ClockSkew = TimeSpan.FromMinutes(1)
            };
        });
        if (!trustEnabled) return;
        var audience = configuration["TrustServiceJwt:Audience"];
        var publicKeyPath = configuration["TrustServiceJwt:PublicKeyPath"];
        if (string.IsNullOrWhiteSpace(trustIssuer) || string.IsNullOrWhiteSpace(audience) ||
            string.IsNullOrWhiteSpace(publicKeyPath) || trustIssuer == configuration["Jwt:Issuer"])
            throw new InvalidOperationException("Configurer un émetteur distinct, une audience et la clé publique TrustService.");
        var rsa = RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(publicKeyPath));
        if (rsa.KeySize < 2048) throw new InvalidOperationException("Clé TrustService trop courte.");
        var publicKey = new RsaSecurityKey(rsa.ExportParameters(false));
        rsa.Dispose();
        authentication.AddJwtBearer("TrustServiceJwt", options =>
        {
            options.MapInboundClaims = false;
            options.TokenValidationParameters = new()
            {
                ValidateIssuer = true, ValidIssuer = trustIssuer, ValidateAudience = true, ValidAudience = audience,
                ValidateLifetime = true, RequireExpirationTime = true, RequireSignedTokens = true,
                ValidateIssuerSigningKey = true, IssuerSigningKey = publicKey,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256], ClockSkew = TimeSpan.FromSeconds(30)
            };
        });
    }
}
