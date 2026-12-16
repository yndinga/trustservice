using System.Security.Cryptography;
using System.Text;
using TrustService.Application;
using TrustService.Domain;
namespace TrustService.Infrastructure.PKBox;
public sealed class PkBoxAdapter(IPkBoxClient client, ChallengeStore challenges) : IPkBoxAuthentication, IPkBoxSignature {
    public Task<Challenge> CreateChallengeAsync(CancellationToken ct) {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(challenges.Create());
    }
    public Task<CertificateIdentity?> AuthenticateAsync(Proof proof, CancellationToken ct) {
        ct.ThrowIfCancellationRequested();
        var challenge = challenges.Consume(proof.ChallengeId);
        if (challenge is null) return Task.FromResult<CertificateIdentity?>(null);
        var response = Decode(proof.Response);
        if (response is null) return Task.FromResult<CertificateIdentity?>(null);
        var verified = client.Verify(response, null, "CAdES", ct);
        return Task.FromResult(verified.Valid && verified.Signers.Length == 1 &&
            CryptographicOperations.FixedTimeEquals(verified.Content, Encoding.UTF8.GetBytes(challenge.Payload))
            ? verified.Signers[0] : null);
    }
    public Task<SignatureResult> SignAsync(SignatureRequest request, string userId, string actorId, CancellationToken ct) =>
        throw new IntegrationUnavailableException("Source documentaire et consentement métier à raccorder.");
    public Task<VerificationResult> VerifyAsync(VerificationRequest request, CancellationToken ct) {
        ct.ThrowIfCancellationRequested();
        if (request.Format is not ("CAdES" or "PAdES" or "XAdES"))
            return Task.FromResult(new VerificationResult(false, "UNSUPPORTED_FORMAT"));
        var signature = Decode(request.EncodedSignature);
        var detached = request.DocumentBase64 is null ? null : Decode(request.DocumentBase64);
        if (signature is null || (request.DocumentBase64 is not null && detached is null) ||
            (request.Format == "PAdES" && detached is not null))
            return Task.FromResult(new VerificationResult(false, "INVALID_INPUT"));
        var result = client.Verify(signature, detached, request.Format, ct);
        return Task.FromResult(new VerificationResult(result.Valid,
            result.Valid ? "SIGNATURE_VALID_PROFILE_NOT_ASSESSED" : "SIGNATURE_INVALID"));
    }
    private static byte[]? Decode(string value) {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 16 * 1024 * 1024) return null;
        try { return Convert.FromBase64String(value); }
        catch (FormatException) { return null; }
    }
}
