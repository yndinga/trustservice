using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using TrustService.Application;
using TrustService.Domain;
using TrustService.Infrastructure.PKBox;

public static class CertificateChecks
{
    public static async Task Run(string trustRoot, IHostEnvironment development)
    {
        var path = Path.Combine(trustRoot, ".local", "certificate-checks-ca.cer");
        using var rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest("CN=Checks CA", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var root = rootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddDays(30));
        File.WriteAllBytes(path, root.RawData);
        using var leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest("CN=Checks user", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        using var valid = leafRequest.Create(root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), RandomNumberGenerator.GetBytes(16));
        using var expired = leafRequest.Create(root, DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(-1), RandomNumberGenerator.GetBytes(16));
        using var unknown = leafRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var wrongKey = RSA.Create(2048);
        var store = new ChallengeStore(TimeProvider.System);
        var options = Options.Create(new DevelopmentCertificateOptions { Enabled = true, RootCertificatePath = path });
        var auth = new DevelopmentCertificateAuthentication(store, options, development);
        async Task Test(X509Certificate2 certificate, RSA signer, bool expected, string name)
        {
            var challenge = await auth.CreateChallengeAsync(default);
            var response = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(new {
                CertificateBase64 = Convert.ToBase64String(certificate.RawData),
                SignatureBase64 = Convert.ToBase64String(signer.SignData(Encoding.UTF8.GetBytes(challenge.Payload), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
            }));
            var identity = await auth.AuthenticateAsync(new Proof(challenge.Id, response), default);
            if ((identity is not null) != expected) throw new Exception(name);
            Console.WriteLine("PASS " + name);
        }
        await Test(valid, leafKey, true, "Valid development CA and RSA signature");
        await Test(expired, leafKey, false, "Expired development certificate rejected");
        await Test(unknown, leafKey, false, "Unknown CA rejected");
        await Test(valid, wrongKey, false, "Signature without possession of certificate key rejected");
        var additionalPath = Path.Combine(trustRoot, ".local", "certificate-checks-additional-ca.cer");
        using var additionalRootKey = RSA.Create(2048);
        var additionalRequest = new CertificateRequest("CN=Additional checks CA", additionalRootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        additionalRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        additionalRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var additionalRoot = additionalRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(5));
        File.WriteAllBytes(additionalPath, additionalRoot.RawData);
        using var additionalUser = leafRequest.Create(additionalRoot, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), RandomNumberGenerator.GetBytes(16));
        await Test(additionalUser, leafKey, false, "Additional CA is refused until explicitly configured");
        options.Value.AdditionalRootCertificatePaths = [additionalPath];
        await Test(additionalUser, leafKey, true, "Additional configured CA accepts the new user certificate");
        await Test(valid, leafKey, true, "Existing primary CA and certificates remain accepted");
        await Test(unknown, leafKey, false, "Multiple configured CAs do not accept an unknown CA");
        var production = new TestProductionEnvironment();
        try {
            await new DevelopmentCertificateAuthentication(store, options, production).CreateChallengeAsync(default);
            throw new Exception("Production accepted test mode");
        } catch (IntegrationUnavailableException) { Console.WriteLine("PASS Test certificates forbidden in Production"); }
    }
    private sealed class TestProductionEnvironment : IHostEnvironment {
        public string EnvironmentName { get; set; } = "Production";
        public string ApplicationName { get; set; } = "Checks";
        public string ContentRootPath { get; set; } = ".";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = new Microsoft.Extensions.FileProviders.NullFileProvider();
    }
}
