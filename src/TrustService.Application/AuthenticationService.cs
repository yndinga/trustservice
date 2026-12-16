using TrustService.Domain;
namespace TrustService.Application;
public sealed class AuthenticationService(IPkBoxAuthentication pkbox, IActorsDirectory actors, ITokenIssuer tokens) {
    public Task<Challenge> ChallengeAsync(CancellationToken ct) => pkbox.CreateChallengeAsync(ct);
    public async Task<TokenResult> LoginAsync(Proof proof, CancellationToken ct) {
        var identity = await pkbox.AuthenticateAsync(proof, ct);
        if (identity is null) throw new AuthenticationRejectedException();
        var user = await actors.ResolveAsync(identity, ct);
        if (user is null || !user.Active || !user.ActorActive || string.IsNullOrWhiteSpace(user.UserId) || string.IsNullOrWhiteSpace(user.ActorId)) throw new AuthenticationRejectedException();
        return tokens.Issue(user);
    }
}
