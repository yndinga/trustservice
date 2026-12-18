using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using TrustService.Application;
using TrustService.Domain;

namespace TrustService.Infrastructure.PKBox;

public sealed class DevelopmentCertificateOptions {
    public bool Enabled { get; set; }
    public string RootCertificatePath { get; set; } = "";
    public string[] AdditionalRootCertificatePaths { get; set; } = [];
}
// Real RSA proof with a custom development CA; not a PKBox/Pknet2 CMS proof.
public sealed class DevelopmentCertificateAuthentication(ChallengeStore challenges,
    IOptions<DevelopmentCertificateOptions> options, IHostEnvironment environment) : IPkBoxAuthentication {
    private void Guard() {
        if (!environment.IsDevelopment() || !options.Value.Enabled)
            throw new IntegrationUnavailableException("Authentification de test interdite hors Development.");
    }
    public Task<Challenge> CreateChallengeAsync(CancellationToken ct) {
        Guard(); ct.ThrowIfCancellationRequested(); return Task.FromResult(challenges.Create());
    }
    public Task<CertificateIdentity?> AuthenticateAsync(Proof proof, CancellationToken ct) {
        Guard(); ct.ThrowIfCancellationRequested();
        var challenge = challenges.Consume(proof.ChallengeId);
        if (challenge is null || string.IsNullOrEmpty(proof.Response) || proof.Response.Length > 32768)
            return Task.FromResult<CertificateIdentity?>(null);
        try {
            var response = JsonSerializer.Deserialize<TestProof>(Convert.FromBase64String(proof.Response));
            if (response is null) return Task.FromResult<CertificateIdentity?>(null);
            using var cert = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(response.CertificateBase64));
            var usage = cert.Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault();
            var basic = cert.Extensions.OfType<X509BasicConstraintsExtension>().SingleOrDefault();
            if (usage is null || !usage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature) || basic is null || basic.CertificateAuthority ||
                !DevelopmentCertificateTrust.IsTrustedClient(cert, options.Value)) return Task.FromResult<CertificateIdentity?>(null);
            using var key = cert.GetRSAPublicKey();
            if (key is null || key.KeySize < 2048 || !key.VerifyData(Encoding.UTF8.GetBytes(challenge.Payload),
                Convert.FromBase64String(response.SignatureBase64), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                return Task.FromResult<CertificateIdentity?>(null);
            return Task.FromResult<CertificateIdentity?>(new(cert.Issuer, cert.SerialNumber,
                Convert.ToHexString(SHA256.HashData(cert.RawData))));
        }
        catch (Exception ex) when (ex is JsonException or FormatException or CryptographicException or ArgumentException) {
            return Task.FromResult<CertificateIdentity?>(null);
        }
    }
    private sealed record TestProof(string CertificateBase64, string SignatureBase64);
}
