using System.Collections.Concurrent;
using System.Security.Cryptography;
using TrustService.Application;
using TrustService.Domain;

namespace TrustService.Infrastructure.PKBox;

// Single-instance storage: replace by an atomic distributed store before scale-out.
public sealed class ChallengeStore(TimeProvider clock)
{
    private readonly ConcurrentDictionary<string, Challenge> challenges = new();
    private readonly object gate = new();

    public Challenge Create()
    {
        lock (gate)
        {
            var now = clock.GetUtcNow();
            foreach (var item in challenges)
                if (item.Value.ExpiresAt <= now) challenges.TryRemove(item.Key, out _);
            if (challenges.Count >= 10000) throw new IntegrationUnavailableException("Capacité des challenges atteinte.");
            var challenge = new Challenge(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)),
                Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)), now.AddMinutes(2));
            challenges[challenge.Id] = challenge;
            return challenge;
        }
    }

    public Challenge? Consume(string id) => challenges.TryRemove(id, out var challenge) &&
        challenge.ExpiresAt > clock.GetUtcNow() ? challenge : null;
}
