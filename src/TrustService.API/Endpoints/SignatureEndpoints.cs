using System.Security.Claims;
using TrustService.Application;
using TrustService.Domain;
namespace TrustService.API.Endpoints;
public static class SignatureEndpoints {
    public static void MapSignatureEndpoints(this WebApplication app) {
        var group = app.MapGroup("/api/signatures").RequireAuthorization();
        group.MapPost("/requests", async (SignatureRequest request, ClaimsPrincipal user, IPkBoxSignature pkbox, CancellationToken ct) => {
            var sub = user.FindFirst("sub")?.Value; var actor = user.FindFirst("acteur_id")?.Value;
            if (string.IsNullOrWhiteSpace(sub) || string.IsNullOrWhiteSpace(actor)) return Results.Forbid();
            if (string.IsNullOrWhiteSpace(request.DocumentId) || request.DocumentSha256 is null || request.DocumentSha256.Length != 64 || !request.DocumentSha256.All(Uri.IsHexDigit) || request.Format is not ("CAdES" or "PAdES" or "XAdES")) return Results.BadRequest();
            return Results.Ok(await pkbox.SignAsync(request, sub, actor, ct));
        }).RequireAuthorization("Signature");
        group.MapPost("/verify", async (VerificationRequest request, IPkBoxSignature pkbox, CancellationToken ct) => {
            if (string.IsNullOrWhiteSpace(request.EncodedSignature)) return Results.BadRequest();
            return Results.Ok(await pkbox.VerifyAsync(request, ct));
        }).RequireAuthorization("Verify");
    }
}
