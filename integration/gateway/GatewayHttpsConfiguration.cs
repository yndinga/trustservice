using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Https;

namespace ApiGateway.Services;

public static class GatewayHttpsConfiguration
{
    public static void Configure(WebApplicationBuilder builder)
    {
        if (!builder.Configuration.GetValue<bool>("MTLS:Enabled")) return;
        var certificatePath = builder.Configuration["Kestrel:Endpoints:Https:Certificate:Path"];
        if (string.IsNullOrWhiteSpace(certificatePath) || !File.Exists(Path.IsPathRooted(certificatePath)
            ? certificatePath : Path.Combine(builder.Environment.ContentRootPath, certificatePath)))
            throw new InvalidOperationException("Certificat serveur HTTPS requis lorsque MTLS est activé.");
        var rootPath = builder.Configuration["GatewayCertificateLogin:ClientRootCertificatePath"];
        X509Certificate2? root = null;
        if (!string.IsNullOrWhiteSpace(rootPath))
        {
#if NET9_0_OR_GREATER
            root = X509CertificateLoader.LoadCertificateFromFile(rootPath);
#else
            root = new X509Certificate2(rootPath);
#endif
        }
        var checkRevocation = builder.Configuration.GetValue<bool>("MTLS:CheckRevocation", true);
        if (!checkRevocation && !builder.Environment.IsDevelopment())
            throw new InvalidOperationException("La vérification de révocation ne peut être désactivée hors Development.");
        builder.WebHost.ConfigureKestrel(options => options.ConfigureHttpsDefaults(https =>
        {
            https.ClientCertificateMode = builder.Configuration.GetValue<bool>("GatewayCertificateLogin:RequestTlsClientCertificate", true)
                ? ClientCertificateMode.AllowCertificate : ClientCertificateMode.NoCertificate;
            https.ClientCertificateValidation = (certificate, _, errors) =>
            {
                if (root is null) return errors == System.Net.Security.SslPolicyErrors.None;
                using var chain = new X509Chain();
                chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                chain.ChainPolicy.CustomTrustStore.Add(root);
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
                chain.ChainPolicy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.2"));
                chain.ChainPolicy.RevocationMode = checkRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck;
                chain.ChainPolicy.DisableCertificateDownloads = true;
                return chain.Build(certificate);
            };
        }));
    }
}
