using System.Text;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Options;
using TrustService.Application;
using TrustService.Domain;
using TrustService.Infrastructure.PKBox;
using TrustService.Infrastructure.Actors;

var clock = new TestClock();
var store = new ChallengeStore(clock);
var client = new TestClient();
var adapter = new PkBoxAdapter(client, store);
var identity = new CertificateIdentity("issuer", "1234", new string('A', 64));
var challenge = await adapter.CreateChallengeAsync(default);
client.Result = new(Encoding.UTF8.GetBytes(challenge.Payload), [identity], true);
var proof = new Proof(challenge.Id, "AQ==");
Check(await adapter.AuthenticateAsync(proof, default) == identity, "Valid proof");
Check(await adapter.AuthenticateAsync(proof, default) is null, "Replay rejected");
challenge = store.Create();
clock.Now = clock.Now.AddMinutes(3);
Check(store.Consume(challenge.Id) is null, "Expired challenge rejected");
challenge = store.Create();
client.Result = new(Encoding.UTF8.GetBytes("another challenge"), [identity], true);
Check(await adapter.AuthenticateAsync(new(challenge.Id, "AQ=="), default) is null, "Cross-challenge proof rejected");
challenge = store.Create();
client.Result = new(Encoding.UTF8.GetBytes(challenge.Payload), [identity], false);
Check(await adapter.AuthenticateAsync(new(challenge.Id, "AQ=="), default) is null, "Untrusted signature rejected");
challenge = store.Create();
client.Result = new(Encoding.UTF8.GetBytes(challenge.Payload), [identity, identity], true);
Check(await adapter.AuthenticateAsync(new(challenge.Id, "AQ=="), default) is null, "Ambiguous signers rejected");
challenge = store.Create();
var consumed = await Task.WhenAll(Enumerable.Range(0, 50).Select(_ => Task.Run(() => store.Consume(challenge.Id))));
Check(consumed.Count(c => c is not null) == 1, "Concurrent consumption is atomic");
foreach (var format in new[] { "CAdES", "PAdES", "XAdES" }) {
    client.Result = new([], [identity], true);
    Check((await adapter.VerifyAsync(new("AQ==", null, format), default)).Valid && client.Format == format, format + " routing");
}
Check(!(await adapter.VerifyAsync(new("invalid", null, "XAdES"), default)).Valid, "Malformed base64 rejected");
Check(!(await adapter.VerifyAsync(new("AQ==", "AQ==", "PAdES"), default)).Valid, "Detached PDF rejected");
Check(!(await adapter.VerifyAsync(new("AQ==", null, "unknown"), default)).Valid, "Unknown format rejected");
try {
    new PkBoxClient(new HttpClient(), Options.Create(new PkBoxOptions())).Verify([1], null, "CAdES");
    throw new Exception("Disabled connector accepted");
} catch (IntegrationUnavailableException) { Console.WriteLine("PASS Disabled connector"); }
using var key = RSA.Create(2048);
using var certificate = new CertificateRequest("CN=Test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
    .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
var handler = new TestHandler();
handler.Body = JsonSerializer.Serialize(new { valid = true, contentBase64 = "AQ==", certificatesBase64 = new[] { Convert.ToBase64String(certificate.RawData) } });
using var http = new HttpClient(handler);
var bridge = new PkBoxClient(http, Options.Create(new PkBoxOptions { Enabled = true, BridgeUrl = "https://bridge.invalid/Verify.ashx", BridgeToken = new string('x', 32) }));
var bridged = bridge.Verify([1], null, "CAdES");
Check(bridged.Valid && bridged.Signers[0].Sha256Thumbprint == Convert.ToHexString(SHA256.HashData(certificate.RawData)), "Bridge certificate identity mapping");
Check(handler.Authorization == "Bearer " + new string('x', 32), "Bridge request authenticated");
handler.Status = HttpStatusCode.BadRequest;
Check(!bridge.Verify([1], null, "CAdES").Valid, "Invalid envelope rejected by bridge");
handler.Status = HttpStatusCode.ServiceUnavailable;
try { bridge.Verify([1], null, "CAdES"); throw new Exception("Bridge failure accepted"); }
catch (IntegrationUnavailableException) { Console.WriteLine("PASS Bridge outage fails closed"); }

var userId = Guid.NewGuid();
var organisationId = Guid.NewGuid();
var sampleUser = new { id = userId, organisationId, code = "TEST-001", roleId = Guid.NewGuid(),
    roleCode = "PAUT", roleLibelle = "Approbation complète", nom = "Test", prenom = "User", actif = "Oui",
    permissions = new Dictionary<string, string> { ["approuver"] = "Oui", ["consulter"] = "Oui", ["rejeter"] = "Non" } };
var usersHandler = new UsersHandler();
usersHandler.Pages.Enqueue(JsonSerializer.Serialize(new { items = Array.Empty<object>(), totalPages = 2, pageNumber = 1 }));
usersHandler.Pages.Enqueue(JsonSerializer.Serialize(new { items = new[] { sampleUser }, totalPages = 2, pageNumber = 2 }));
var usersOptions = new ActorsGatewayOptions { GatewayUrl = "https://gateway.invalid", UsersPath = "/confirmed/users", ServiceBearerToken = "test-service-token" };
using var usersHttp = new HttpClient(usersHandler);
var directoryClient = new UsersGatewayClient(usersHttp, Options.Create(usersOptions), new TestEnvironment());
var resolved = await directoryClient.FindByIdAsync(userId, default);
Check(resolved is { Active: true } && resolved.Id == userId && resolved.OrganisationId == organisationId,
    "Users contract and paginated ID lookup");
Check(resolved!.EnabledPermissions.SequenceEqual(new[] { "approuver", "consulter" }) &&
    !resolved.EnabledPermissions.Contains("SIGNATURE.CREATE"), "Business permissions grant no implicit signature right");
Check(usersHandler.LastUri!.Host == "gateway.invalid" && usersHandler.LastUri.AbsolutePath == "/confirmed/users" &&
    usersHandler.Authorization == "Bearer test-service-token", "Users lookup only through authenticated Gateway");
usersHandler.Pages.Enqueue(JsonSerializer.Serialize(new { items = new[] { sampleUser, sampleUser }, totalPages = 1 }));
await Unavailable(() => directoryClient.FindByIdAsync(userId, default), "Duplicate user ID fails closed");
usersHandler.Pages.Enqueue(JsonSerializer.Serialize(new { items = new[] { sampleUser } }));
await Unavailable(() => directoryClient.FindByIdAsync(userId, default), "Missing pagination fails closed");
usersHandler.Pages.Enqueue("{\"items\":[],\"totalPages\":0}");
Check(await directoryClient.FindByIdAsync(userId, default) is null, "Unknown user rejected");
usersOptions.GatewayUrl = "http://gateway.invalid";
usersOptions.AllowHttpInDevelopment = true;
await Unavailable(() => directoryClient.FindByIdAsync(userId, default), "HTTP forbidden outside Development");
usersOptions.GatewayUrl = "https://gateway.invalid";
usersHandler.Status = HttpStatusCode.Unauthorized;
await Unavailable(() => directoryClient.FindByIdAsync(userId, default), "Gateway unauthorized fails closed");

static async Task Unavailable(Func<Task<GatewayUser?>> operation, string name) {
    try { await operation(); throw new Exception(name); }
    catch (IntegrationUnavailableException) { Console.WriteLine("PASS " + name); }
}

static void Check(bool condition, string name) {
    if (!condition) throw new Exception(name);
    Console.WriteLine("PASS " + name);
}
sealed class TestClock : TimeProvider {
    public DateTimeOffset Now = DateTimeOffset.UtcNow;
    public override DateTimeOffset GetUtcNow() => Now;
}
sealed class TestClient : IPkBoxClient {
    public CheckedEnvelope Result = new([], [], false);
    public string Format = "";
    public CheckedEnvelope Verify(byte[] signature, byte[]? detachedContent, string format, CancellationToken ct = default) { Format = format; return Result; }
}
sealed class TestHandler : HttpMessageHandler {
    public string Body = "";
    public string? Authorization;
    public HttpStatusCode Status = HttpStatusCode.OK;
    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken ct) {
        Authorization = request.Headers.Authorization?.ToString();
        return new(Status) { Content = new StringContent(Body) };
    }
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => Task.FromResult(Send(request, ct));
}
sealed class UsersHandler : HttpMessageHandler {
    public Queue<string> Pages = new();
    public Uri? LastUri;
    public string? Authorization;
    public HttpStatusCode Status = HttpStatusCode.OK;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) {
        LastUri = request.RequestUri;
        Authorization = request.Headers.Authorization?.ToString();
        return Task.FromResult(new HttpResponseMessage(Status) { Content = new StringContent(Pages.Count > 0 ? Pages.Dequeue() : "{}") });
    }
}
sealed class TestEnvironment : Microsoft.Extensions.Hosting.IHostEnvironment {
    public string EnvironmentName { get; set; } = "Production";
    public string ApplicationName { get; set; } = "Checks";
    public string ContentRootPath { get; set; } = ".";
    public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = new Microsoft.Extensions.FileProviders.NullFileProvider();
}
