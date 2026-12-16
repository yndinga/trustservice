using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ApiGateway.Services;
using ApiGateway.Middleware;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using TrustService.Infrastructure.PKBox;
using TrustService.Infrastructure.Actors;

try {
var trustRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../.."));
var requestedRoot = args.FirstOrDefault(a => !a.StartsWith("--"));
if (requestedRoot is not null && Directory.Exists(Path.Combine(Path.GetFullPath(requestedRoot), "src"))) trustRoot = Path.GetFullPath(requestedRoot);
var apiDirectory = Path.Combine(trustRoot, "src", "TrustService.API");
var localConfigPath = Path.GetFullPath(Path.Combine(trustRoot, "..", "ApiGateway", "ApiGateway", "appsettings.TrustService.Local.json"));
if (!File.Exists(localConfigPath)) localConfigPath = Path.Combine(trustRoot, ".local", "gateway-development.json");
var gatewayBuilder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Development", Args = [] });
gatewayBuilder.Logging.ClearProviders();
gatewayBuilder.Configuration.AddJsonFile(localConfigPath, optional: false);
gatewayBuilder.Configuration["Jwt:Issuer"] = "https://legacy.integration.test";
gatewayBuilder.Configuration["Jwt:Audience"] = "legacy-api";
var legacyKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
gatewayBuilder.Configuration["Jwt:SigningKey"] = legacyKey;
gatewayBuilder.Services.AddGatewayJwtAuthentication(gatewayBuilder.Configuration);
gatewayBuilder.Services.AddAuthorization();
gatewayBuilder.Services.AddHttpClient("TrustDirectory").ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });

if (args.Contains("--serve-live")) {
    gatewayBuilder.WebHost.UseUrls("http://localhost:5081");
    var live = gatewayBuilder.Build();
    live.UseMiddleware<TrustDirectoryProxyMiddleware>();
    live.UseAuthentication(); live.UseAuthorization();
    live.MapGet("/health", () => Results.Ok());
    Console.WriteLine("Development-only service relay: http://localhost:5081");
    await live.RunAsync(); return;
}

using var identityConfig = JsonDocument.Parse(File.ReadAllText(Path.Combine(apiDirectory, "appsettings.Local.json")));
var testBinding = identityConfig.RootElement.GetProperty("CertificateUsers").GetProperty("Bindings").EnumerateObject().First().Value;
var userId = testBinding.GetProperty("UserId").GetGuid();
var actorId = testBinding.GetProperty("ActorId").GetGuid();
var organisationId = testBinding.GetProperty("OrganisationId").GetGuid();
var userActive = true; var actorActive = true; var omitActorStatus = false; var receivedSecret = false;
var fixtureBuilder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [] });
fixtureBuilder.Logging.ClearProviders(); fixtureBuilder.WebHost.UseUrls("http://127.0.0.1:0");
await using var fixture = fixtureBuilder.Build();
fixture.MapGet("/api/v1/utilisateurs", (HttpContext context) => {
    receivedSecret |= context.Request.Headers.ContainsKey("Authorization");
    return Results.Json(new { succeeded = true, items = new[] { new { id = userId, organisationId,
        code = "TEST-001", roleId = (Guid?)null, roleCode = "PAUT", roleLibelle = "Test", nom = "Test", prenom = "User",
        actif = userActive ? "Oui" : "Non", permissions = new Dictionary<string, string> { ["consulter"] = "Oui", ["approuver"] = "Oui" } } }, totalPages = 1, pageNumber = 1 });
});
fixture.MapGet("/api/v1/acteurs/{id:guid}", (Guid id) => omitActorStatus
    ? Results.Json(new { succeeded = true, data = new { acteur = new { id } } })
    : Results.Json(new { succeeded = true, data = new { acteur = new { id, actif = actorActive ? "Oui" : "Non" } } }));
await fixture.StartAsync();
string Address(WebApplication app) => app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
gatewayBuilder.Configuration["TrustDirectory:ActorsBaseUrl"] = Address(fixture);
gatewayBuilder.WebHost.UseUrls("http://127.0.0.1:0");
await using var gateway = gatewayBuilder.Build();
gateway.UseMiddleware<TrustDirectoryProxyMiddleware>();
gateway.UseAuthentication(); gateway.UseAuthorization();
gateway.UseMiddleware<AuthenticatedUserHeadersMiddleware>();
gateway.MapGet("/protected", (HttpContext c) => Results.Json(new { userId = c.Request.Headers["X-User-Code"].ToString(),
    permissions = c.Request.Headers["X-User-Permissions"].ToString() })).RequireAuthorization();
await gateway.StartAsync();
await CertificateChecks.Run(trustRoot, gateway.Environment);
using var http = new HttpClient();
var gatewayUrl = Address(gateway);
var secret = gatewayBuilder.Configuration["TrustDirectory:ServiceToken"]!;
async Task Status(HttpMethod method, string path, string? auth, HttpStatusCode expected) {
    using var request = new HttpRequestMessage(method, gatewayUrl + path);
    if (auth is not null) request.Headers.Authorization = AuthenticationHeaderValue.Parse(auth);
    using var response = await http.SendAsync(request);
    Check(response.StatusCode == expected, method + " " + path + " -> " + (int)expected);
}
await Status(HttpMethod.Get, "/internal/trust/acteurs/utilisateurs", null, HttpStatusCode.Unauthorized);
await Status(HttpMethod.Get, "/internal/trust/acteurs/utilisateurs", "Service wrong", HttpStatusCode.Unauthorized);
await Status(HttpMethod.Post, "/internal/trust/acteurs/utilisateurs", "Service " + secret, HttpStatusCode.MethodNotAllowed);
await Status(HttpMethod.Get, "/internal/trust/acteurs/other", "Service " + secret, HttpStatusCode.NotFound);
await Status(HttpMethod.Get, "/protected", "Service " + secret, HttpStatusCode.Unauthorized);
await Status(HttpMethod.Get, "/internal/trust/acteurs/utilisateurs", "Service " + secret, HttpStatusCode.OK);
Check(!receivedSecret, "Service secret not forwarded downstream");

using var manifest = JsonDocument.Parse(File.ReadAllText(Path.Combine(trustRoot, ".local", "test-client.json")));
using var cert = X509CertificateLoader.LoadPkcs12FromFile(manifest.RootElement.GetProperty("PfxPath").GetString()!,
    manifest.RootElement.GetProperty("PfxPassword").GetString(), X509KeyStorageFlags.EphemeralKeySet);
using var userKey = cert.GetRSAPrivateKey()!;
// Start the actual TrustService API; no mocked authentication/JWT endpoints.
var portProbe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0); portProbe.Start();
var port = ((System.Net.IPEndPoint)portProbe.LocalEndpoint).Port; portProbe.Stop();
var apiUrl = "http://127.0.0.1:" + port;
var start = new ProcessStartInfo("dotnet") { WorkingDirectory = apiDirectory, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
start.ArgumentList.Add(Path.Combine(apiDirectory, "bin", "Debug", "net10.0", "TrustService.API.dll"));
start.ArgumentList.Add("--urls"); start.ArgumentList.Add(apiUrl);
start.Environment["ASPNETCORE_ENVIRONMENT"] = "Development";
start.Environment["ActorsGateway__GatewayUrl"] = gatewayUrl;
start.Environment["Logging__LogLevel__Default"] = "Warning";
using var api = Process.Start(start)!;
api.BeginOutputReadLine(); api.BeginErrorReadLine();
try {
    var ready = false;
    for (var attempt = 0; attempt < 60; attempt++) {
        if (api.HasExited) throw new Exception("TrustService startup failed");
        try { using var ping = await http.GetAsync(apiUrl + "/health/live"); if (ping.IsSuccessStatusCode) { ready = true; break; } }
        catch (HttpRequestException) { }
        await Task.Delay(200);
    }
    Check(ready, "Actual TrustService API started");
    using var openapi = await http.GetAsync(apiUrl + "/openapi/v1.json");
    Check(openapi.StatusCode == HttpStatusCode.OK, "OpenAPI generation with patched dependency");
    async Task<(HttpResponseMessage Response, string Proof)> Login() {
        using var challengeResponse = await http.PostAsync(apiUrl + "/api/auth/challenge", null);
        using var challenge = JsonDocument.Parse(await challengeResponse.Content.ReadAsStringAsync());
        var id = challenge.RootElement.GetProperty("id").GetString();
        var payload = challenge.RootElement.GetProperty("payload").GetString()!;
        var signed = userKey.SignData(Encoding.UTF8.GetBytes(payload), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var proof = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(new { CertificateBase64 = Convert.ToBase64String(cert.RawData), SignatureBase64 = Convert.ToBase64String(signed) }));
        var body = JsonSerializer.Serialize(new { challengeId = id, response = proof });
        return (await http.PostAsync(apiUrl + "/api/auth/login", new StringContent(body, Encoding.UTF8, "application/json")), body);
    }
    var first = await Login(); using var login = first.Response;
    Check(login.StatusCode == HttpStatusCode.OK, "Certificate -> Gateway -> users + actor -> actual JWT");
    using var loginJson = JsonDocument.Parse(await login.Content.ReadAsStringAsync());
    var token = loginJson.RootElement.GetProperty("accessToken").GetString()!;
    var decoded = new JwtSecurityTokenHandler().ReadJwtToken(token);
    Check(decoded.Claims.Single(c => c.Type == "acteur_id").Value == actorId.ToString() &&
        decoded.Claims.Single(c => c.Type == "auth_method").Value == "DEVELOPMENT_CERTIFICATE", "JWT distinguishes actor ID and development authentication");
    using var request = new HttpRequestMessage(HttpMethod.Get, gatewayUrl + "/protected");
    request.Headers.Authorization = new("Bearer", token);
    using var accepted = await http.SendAsync(request);
    using var acceptedJson = JsonDocument.Parse(await accepted.Content.ReadAsStringAsync());
    Check(accepted.StatusCode == HttpStatusCode.OK && acceptedJson.RootElement.GetProperty("userId").GetString() == userId.ToString() &&
        acceptedJson.RootElement.GetProperty("permissions").GetString()!.Contains("consulter"), "Gateway accepts real RS256 JWT and forwards claims");
    using var replay = await http.PostAsync(apiUrl + "/api/auth/login", new StringContent(first.Proof, Encoding.UTF8, "application/json"));
    Check(replay.StatusCode == HttpStatusCode.Unauthorized, "Actual API rejects replay");
    userActive = false; var inactiveUser = await Login(); using (inactiveUser.Response) Check(inactiveUser.Response.StatusCode == HttpStatusCode.Unauthorized, "Inactive user cannot get JWT");
    userActive = true; actorActive = false; var inactiveActor = await Login(); using (inactiveActor.Response) Check(inactiveActor.Response.StatusCode == HttpStatusCode.Unauthorized, "Inactive actor cannot get JWT");
    actorActive = true; omitActorStatus = true; var missingStatus = await Login(); using (missingStatus.Response) Check(missingStatus.Response.StatusCode == HttpStatusCode.ServiceUnavailable, "Missing actor status fails closed");
    var legacyToken = new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken("https://legacy.integration.test", "legacy-api",
        [new Claim(ClaimTypes.NameIdentifier, "legacy-user")], expires: DateTime.UtcNow.AddMinutes(1),
        signingCredentials: new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(legacyKey)), SecurityAlgorithms.HmacSha256)));
    await Status(HttpMethod.Get, "/protected", "Bearer " + legacyToken, HttpStatusCode.OK);
    await Status(HttpMethod.Get, "/internal/trust/acteurs/utilisateurs", "Bearer " + token, HttpStatusCode.Unauthorized);
    var corrupted = token[..token.LastIndexOf('.')] + "." + Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(384));
    await Status(HttpMethod.Get, "/protected", "Bearer " + corrupted, HttpStatusCode.Unauthorized);
} finally { if (!api.HasExited) api.Kill(entireProcessTree: true); await api.WaitForExitAsync(); }
await gateway.StopAsync(); await fixture.StopAsync();
static void Check(bool success, string description) { if (!success) throw new Exception(description); Console.WriteLine("PASS " + description); }
} catch (Exception ex) { Console.Error.WriteLine(ex.GetType().Name + ": " + ex.Message); Environment.ExitCode = 1; }
