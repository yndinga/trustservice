using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using TrustService.Application;
using TrustService.Domain;
namespace TrustService.Infrastructure.Tokens;
public sealed class JwtIssuer(RsaSecurityKey key, string issuer, string audience, string authMethod = "PKBOX_PKI") : ITokenIssuer {
    public TokenResult Issue(ActorUser user) {
        var now = DateTimeOffset.UtcNow;
        var expires = now.AddMinutes(5);
        var claims = new List<Claim> { new("sub", user.UserId), new("acteur_id", user.ActorId), new("jti", Guid.NewGuid().ToString()), new("auth_method", authMethod), new("iat", now.ToUnixTimeSeconds().ToString(), ClaimValueTypes.Integer64) };
        claims.AddRange(user.Permissions.Select(p => new Claim("permissions", p)));
        foreach (var item in new[] { ("userCode", user.UserCode), ("displayName", user.DisplayName),
            ("role", user.RoleCode), ("organisationId", user.OrganisationId), ("organisationName", user.OrganisationName) })
            if (!string.IsNullOrWhiteSpace(item.Item2)) claims.Add(new Claim(item.Item1, item.Item2));
        var jwt = new JwtSecurityToken(issuer, audience, claims, now.UtcDateTime, expires.UtcDateTime, new SigningCredentials(key, SecurityAlgorithms.RsaSha256));
        return new(new JwtSecurityTokenHandler().WriteToken(jwt), expires);
    }
    public object Jwks() {
        var p = key.Rsa!.ExportParameters(false);
        return new { keys = new[] { new { kty = "RSA", use = "sig", alg = "RS256", kid = key.KeyId, n = Base64UrlEncoder.Encode(p.Modulus!), e = Base64UrlEncoder.Encode(p.Exponent!) } } };
    }
}
