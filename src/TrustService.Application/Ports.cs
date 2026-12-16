using TrustService.Domain;
namespace TrustService.Application;
public interface IPkBoxAuthentication {
    Task<Challenge> CreateChallengeAsync(CancellationToken ct);
    // Adapter must verify authenticity, expiry, one-time consumption, certificate trust and revocation.
    Task<CertificateIdentity?> AuthenticateAsync(Proof proof, CancellationToken ct);
}
public interface IActorsDirectory {
    Task<ActorUser?> ResolveAsync(CertificateIdentity identity, CancellationToken ct);
}
public interface ITokenIssuer { TokenResult Issue(ActorUser user); }
public interface IPkBoxSignature {
    // Must bind consent, document digest and certificate to the authenticated user.
    Task<SignatureResult> SignAsync(SignatureRequest request, string userId, string actorId, CancellationToken ct);
    Task<VerificationResult> VerifyAsync(VerificationRequest request, CancellationToken ct);
}
public sealed class IntegrationUnavailableException(string message) : Exception(message);
public sealed class AuthenticationRejectedException() : Exception("Authentification refusée.");
