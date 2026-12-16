namespace TrustService.Domain;
public sealed record Challenge(string Id, string Payload, DateTimeOffset ExpiresAt);
public sealed record Proof(string ChallengeId, string Response);
public sealed record CertificateIdentity(string Issuer, string SerialNumber, string Sha256Thumbprint);
public sealed record ActorUser(string UserId, string ActorId, bool Active, bool ActorActive, string[] Permissions,
    string? UserCode = null, string? DisplayName = null, string? RoleCode = null, string? OrganisationId = null, string? OrganisationName = null);
public sealed record TokenResult(string AccessToken, DateTimeOffset ExpiresAt);
public sealed record SignatureRequest(string DocumentId, string DocumentSha256, string Format);
public sealed record SignatureResult(string EncodedSignature, string Format);
public sealed record VerificationRequest(string EncodedSignature, string? DocumentBase64, string Format = "CAdES");
public sealed record VerificationResult(bool Valid, string Status);
