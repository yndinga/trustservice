using System.Security.Claims;
using TrustService.Application;
using TrustService.Domain;
namespace TrustService.API.Endpoints;
public static class AuthenticationEndpoints {
    public static void MapAuthenticationEndpoints(this WebApplication app) {
        var group = app.MapGroup("/api/auth");
        group.MapPost("/challenge", async (AuthenticationService auth, HttpContext ctx, CancellationToken ct) => {
            ctx.Response.Headers.CacheControl = "no-store";
            return Results.Ok(await auth.ChallengeAsync(ct));
        }).AllowAnonymous().RequireRateLimiting("auth");
        group.MapPost("/login", async (Proof proof, AuthenticationService auth, HttpContext ctx, CancellationToken ct) => {
            if (string.IsNullOrWhiteSpace(proof.ChallengeId) || string.IsNullOrWhiteSpace(proof.Response) || proof.Response.Length > 262144) return Results.BadRequest();
            ctx.Response.Headers.CacheControl = "no-store";
            return Results.Ok(await auth.LoginAsync(proof, ct));
        }).AllowAnonymous().RequireRateLimiting("auth");
        group.MapGet("/me", (ClaimsPrincipal user) => Results.Ok(new { userId = user.FindFirst("sub")?.Value, acteurId = user.FindFirst("acteur_id")?.Value, permissions = user.FindAll("permissions").Select(c => c.Value) })).RequireAuthorization();
        // Explicitly unavailable until durable session storage and rotation are implemented.
        group.MapPost("/refresh", () => Results.Problem(statusCode: 501, title: "Renouvellement non implémenté")).AllowAnonymous().RequireRateLimiting("auth");
        group.MapPost("/logout", () => Results.Problem(statusCode: 501, title: "Révocation non implémentée")).RequireAuthorization();
    }
}
