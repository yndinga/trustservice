using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Options;
using TrustService.Application;
using TrustService.Domain;

namespace TrustService.Infrastructure.PKBox;

public sealed class PkBoxOptions {
    public bool Enabled { get; set; }
    public string BridgeUrl { get; set; } = "";
    public string BridgeToken { get; set; } = "";
    public int TimeoutMilliseconds { get; set; } = 15000;
}
public sealed record CheckedEnvelope(byte[] Content, CertificateIdentity[] Signers, bool Valid);
public interface IPkBoxClient {
    CheckedEnvelope Verify(byte[] signature, byte[]? detachedContent, string format, CancellationToken ct = default);
}

// The supplied SDK depends on ICertificatePolicy and must run in the Framework bridge.
public sealed class PkBoxClient(HttpClient http, IOptions<PkBoxOptions> options) : IPkBoxClient {
    public CheckedEnvelope Verify(byte[] signature, byte[]? detachedContent, string format, CancellationToken ct = default) {
        var config = options.Value;
        if (!config.Enabled) throw new IntegrationUnavailableException("Connecteur PKBox désactivé.");
        if (!Uri.TryCreate(config.BridgeUrl, UriKind.Absolute, out var url) ||
            url.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(url.UserInfo) ||
            config.BridgeToken.Length < 32 ||
            config.TimeoutMilliseconds is < 1000 or > 60000)
            throw new IntegrationUnavailableException("Configuration PKBox incorrecte.");
        try {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(config.TimeoutMilliseconds);
            using var request = new HttpRequestMessage(HttpMethod.Post, url);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", config.BridgeToken);
            request.Content = JsonContent.Create(new { format, signatureBase64 = Convert.ToBase64String(signature),
                documentBase64 = detachedContent is null ? null : Convert.ToBase64String(detachedContent) });
            using var response = http.Send(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (response.StatusCode == System.Net.HttpStatusCode.BadRequest) return new([], [], false);
            if (!response.IsSuccessStatusCode) throw new IntegrationUnavailableException("Pont PKBox indisponible.");
            using var stream = response.Content.ReadAsStream(timeout.Token);
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            int count;
            while ((count = stream.ReadAsync(chunk.AsMemory(), timeout.Token).AsTask().GetAwaiter().GetResult()) != 0) {
                if (buffer.Length + count > 24 * 1024 * 1024) throw new IntegrationUnavailableException("Réponse PKBox trop volumineuse.");
                buffer.Write(chunk, 0, count);
            }
            var result = JsonSerializer.Deserialize<BridgeResult>(buffer.ToArray(), new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            if (result is null) throw new IntegrationUnavailableException("Réponse PKBox incorrecte.");
            if (!result.Valid || result.CertificatesBase64 is not { Length: > 0 and <= 100 }) return new([], [], false);
            var identities = result.CertificatesBase64.Select(encoded => {
                using var cert = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(encoded));
                return new CertificateIdentity(cert.Issuer, cert.SerialNumber, Convert.ToHexString(SHA256.HashData(cert.RawData)));
            }).ToArray();
            return new(Convert.FromBase64String(result.ContentBase64 ?? ""), identities, true);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException or JsonException or FormatException or CryptographicException) {
            throw new IntegrationUnavailableException("Vérification PKBox impossible.");
        }
    }
    private sealed record BridgeResult(bool Valid, string? ContentBase64, string[]? CertificatesBase64);
}
