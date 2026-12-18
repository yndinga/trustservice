using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace TrustService.Infrastructure.PKBox;

// Called only by the Development authentication paths; all roots are administrator-configured files.
public static class DevelopmentCertificateTrust
{
    public static bool IsTrustedClient(X509Certificate2 certificate, DevelopmentCertificateOptions options)
    {
        var paths = new[] { options.RootCertificatePath }.Concat(options.AdditionalRootCertificatePaths)
            .Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (paths.Length is < 1 or > 8) throw new CryptographicException("Autorités de test non configurées ou trop nombreuses.");
        var roots = new List<X509Certificate2>();
        try
        {
            using var chain = new X509Chain();
            foreach (var path in paths)
            {
                var root = X509CertificateLoader.LoadCertificateFromFile(path);
                roots.Add(root);
                chain.ChainPolicy.CustomTrustStore.Add(root);
            }
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // Test CAs have no revocation service.
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
            return chain.Build(certificate);
        }
        finally { foreach (var root in roots) root.Dispose(); }
    }
}
