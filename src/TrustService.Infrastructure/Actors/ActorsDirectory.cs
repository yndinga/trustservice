using TrustService.Application;
using TrustService.Domain;
using Microsoft.Extensions.Options;
namespace TrustService.Infrastructure.Actors;
public sealed class CertificateUserOptions {
    public Dictionary<string, CertificateUserBinding> Bindings { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}
public sealed record CertificateUserBinding(Guid UserId, Guid ActorId, Guid OrganisationId);
public sealed class ActorsDirectory(UsersGatewayClient users, ActorStatusGatewayClient actors,
    IOptions<CertificateUserOptions> options) : IActorsDirectory {
    public async Task<ActorUser?> ResolveAsync(CertificateIdentity identity, CancellationToken ct) {
        var matches = options.Value.Bindings.Where(p => string.Equals(p.Key, identity.Sha256Thumbprint, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (matches.Length != 1 || matches[0].Value is not { } binding || binding.UserId == Guid.Empty ||
            binding.ActorId == Guid.Empty || binding.OrganisationId == Guid.Empty) return null;
        var user = await users.FindByIdAsync(binding.UserId, ct);
        if (user is null || !user.Active || user.OrganisationId != binding.OrganisationId) return null;
        // The live contract does not equate organisationId with acteur.id. Use an explicit enrollment binding.
        if (!await actors.IsActiveAsync(binding.ActorId, ct)) return null;
        return new(user.Id.ToString(), binding.ActorId.ToString(), true, true, user.EnabledPermissions,
            user.Code, (user.Prenom + " " + user.Nom).Trim(), user.RoleCode, user.OrganisationId.ToString(), user.RaisonSociale);
    }
}
