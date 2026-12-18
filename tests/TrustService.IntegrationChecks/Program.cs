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
gatewayBuilder.Services.AddHttpClient<GatewayCertificateLogin>().ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
gatewayBuilder.Services.AddHttpClient<GatewayFileCertificateLogin>().ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
gatewayBuilder.Services.AddCors(options => options.AddPolicy("Browser", policy => policy.WithOrigins("https://localhost:8443").AllowAnyHeader().AllowAnyMethod().AllowCredentials()));

if (args.Contains("--serve-live")) {
    gatewayBuilder.Configuration["Kestrel:Endpoints:Http:Url"] = "http://127.0.0.1:5081";
    gatewayBuilder.Configuration["Kestrel:Endpoints:Https:Url"] = "https://127.0.0.1:5001";
    GatewayHttpsConfiguration.Configure(gatewayBuilder);
    gatewayBuilder.WebHost.UseUrls("http://localhost:5081");
    var live = gatewayBuilder.Build();
    live.UseMiddleware<TrustDirectoryProxyMiddleware>();
    live.UseAuthentication(); live.UseAuthorization();
    live.UseCors("Browser");
    live.MapPost("/bff/auth/certificate-login", (HttpContext c, GatewayCertificateLogin login) => login.LoginAsync(c));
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
string Address(WebApplication app) => app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First(a => a.StartsWith("http://"));
gatewayBuilder.Configuration["TrustDirectory:ActorsBaseUrl"] = Address(fixture);
gatewayBuilder.WebHost.UseUrls("http://127.0.0.1:0");
gatewayBuilder.Configuration["Kestrel:Endpoints:Http:Url"] = "http://127.0.0.1:0";
gatewayBuilder.Configuration["Kestrel:Endpoints:Https:Url"] = "https://127.0.0.1:0";
GatewayHttpsConfiguration.Configure(gatewayBuilder);
await using var gateway = gatewayBuilder.Build();
gateway.UseMiddleware<TrustDirectoryProxyMiddleware>();
gateway.UseAuthentication(); gateway.UseAuthorization();
gateway.UseCors("Browser");
gateway.UseMiddleware<AuthenticatedUserHeadersMiddleware>();
gateway.MapGet("/protected", (HttpContext c) => Results.Json(new { userId = c.Request.Headers["X-User-Code"].ToString(),
    permissions = c.Request.Headers["X-User-Permissions"].ToString() })).RequireAuthorization();
gateway.MapPost("/bff/auth/certificate-login", (HttpContext c, GatewayCertificateLogin login) => login.LoginAsync(c));
gateway.MapFileCertificateLogin();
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
    manifest.RootElement.GetProperty("PfxPassword").GetString(), X509KeyStorageFlags.DefaultKeySet);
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
var registryDirectory = Path.Combine(trustRoot, "artifacts", "registry-integration-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(registryDirectory);
var managementToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
using var registryRootKey = RSA.Create(2048);
var registryRootRequest = new CertificateRequest("CN=Registry integration CA", registryRootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
registryRootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
registryRootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
using var registryRoot = registryRootRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(3));
var registryRootPath = Path.Combine(registryDirectory, "ca.cer"); File.WriteAllBytes(registryRootPath, registryRoot.RawData);
var registryUserRequest = new CertificateRequest("CN=Registered integration user", userKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
registryUserRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
registryUserRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
using var registryCertificate = registryUserRequest.Create(registryRoot, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1), RandomNumberGenerator.GetBytes(16));
start.Environment["DevelopmentCertificate__AdditionalRootCertificatePaths__0"] = registryRootPath;
start.Environment["CertificateRegistry__Enabled"] = "true";
start.Environment["CertificateRegistry__DatabasePath"] = Path.Combine(registryDirectory, "certificates.db");
start.Environment["CertificateRegistry__ManagementToken"] = managementToken;
start.Environment["CertificateRegistry__AllowHttpInDevelopment"] = "true";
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
    gatewayBuilder.Configuration["GatewayCertificateLogin:TrustServiceUrl"] = apiUrl;
    using var openapi = await http.GetAsync(apiUrl + "/openapi/v1.json");
    Check(openapi.StatusCode == HttpStatusCode.OK, "OpenAPI generation with patched dependency");
    async Task<(HttpResponseMessage Response, string Proof)> Login(X509Certificate2? selectedCertificate = null) {
        using var challengeResponse = await http.PostAsync(apiUrl + "/api/auth/challenge", null);
        using var challenge = JsonDocument.Parse(await challengeResponse.Content.ReadAsStringAsync());
        var id = challenge.RootElement.GetProperty("id").GetString();
        var payload = challenge.RootElement.GetProperty("payload").GetString()!;
        var signed = userKey.SignData(Encoding.UTF8.GetBytes(payload), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var proof = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(new { CertificateBase64 = Convert.ToBase64String((selectedCertificate ?? cert).RawData), SignatureBase64 = Convert.ToBase64String(signed) }));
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
    Check(accepted.StatusCode == HttpStatusCode.OK && acceptedJson.RootElement.GetProperty("userId").GetString() == "TEST-001" &&
        acceptedJson.RootElement.GetProperty("permissions").GetString()!.Contains("consulter"), "Gateway accepts real RS256 JWT and forwards claims");
    using var replay = await http.PostAsync(apiUrl + "/api/auth/login", new StringContent(first.Proof, Encoding.UTF8, "application/json"));
    Check(replay.StatusCode == HttpStatusCode.Unauthorized, "Actual API rejects replay");
    var httpsUrl = gateway.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First(a => a.StartsWith("https://"));
    using var httpsRoot = X509CertificateLoader.LoadCertificateFromFile(Path.Combine(trustRoot, ".local", "https", "https-ca.cer"));
    HttpClientHandler TlsHandler(bool withCertificate) {
        var handler = new HttpClientHandler { AllowAutoRedirect = false };
        if (withCertificate) handler.ClientCertificates.Add(cert);
        handler.ServerCertificateCustomValidationCallback = (_, serverCertificate, _, errors) => {
            if (serverCertificate is null || (errors & (System.Net.Security.SslPolicyErrors.RemoteCertificateNameMismatch | System.Net.Security.SslPolicyErrors.RemoteCertificateNotAvailable)) != 0) return false;
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(httpsRoot);
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            return chain.Build(serverCertificate);
        };
        return handler;
    }
    using var tlsNoCertificate = new HttpClient(TlsHandler(false));
    using var noCertificate = await tlsNoCertificate.PostAsJsonAsync(httpsUrl + "/bff/auth/certificate-login", new { });
    Check(noCertificate.StatusCode == HttpStatusCode.BadRequest, "HTTPS login refuses missing browser certificate");
    var registrationUrl = httpsUrl + "/bff/admin/development-certificates";
    var registeredFingerprint = Convert.ToHexString(SHA256.HashData(registryCertificate.RawData));
    var registration = new { certificateBase64 = Convert.ToBase64String(registryCertificate.RawData), userId, actorId, organisationId };
    async Task<HttpResponseMessage> Manage(HttpMethod method, string suffix, object? body, string? authorization) {
        using var message = new HttpRequestMessage(method, registrationUrl + suffix);
        if (body is not null) message.Content = JsonContent.Create(body);
        if (authorization is not null) message.Headers.Authorization = AuthenticationHeaderValue.Parse(authorization);
        return await tlsNoCertificate.SendAsync(message);
    }
    using var noAdmin = await Manage(HttpMethod.Post, "", registration, null);
    using var userAdmin = await Manage(HttpMethod.Post, "", registration, "Bearer " + token);
    using var wrongAdmin = await Manage(HttpMethod.Post, "", registration, "Service " + new string('Z', 48));
    Check(noAdmin.StatusCode == HttpStatusCode.Unauthorized && userAdmin.StatusCode == HttpStatusCode.Unauthorized && wrongAdmin.StatusCode == HttpStatusCode.Unauthorized,
        "Certificate registry refuses anonymous callers, ordinary user JWTs and incorrect management secrets");
    using var enrolled = await Manage(HttpMethod.Post, "", registration, "Service " + managementToken);
    using var enrolledAgain = await Manage(HttpMethod.Post, "", registration, "Service " + managementToken);
    Check(enrolled.StatusCode == HttpStatusCode.OK && enrolledAgain.StatusCode == HttpStatusCode.OK, "Public certificate enrolled idempotently through HTTPS Gateway without JSON edits");
    using var registryStatus = await Manage(HttpMethod.Get, "/" + registeredFingerprint, null, "Service " + managementToken);
    Check(registryStatus.StatusCode == HttpStatusCode.OK, "Registry metadata is available only through protected administration route");
    using var privateRegistration = await Manage(HttpMethod.Post, "", new { registration.certificateBase64, userId, actorId, organisationId, pfxPassword = "not-allowed" }, "Service " + managementToken);
    Check(privateRegistration.StatusCode == HttpStatusCode.BadRequest, "Registry rejects private-key and password fields");
    var registeredLogin = await Login(registryCertificate);
    using (registeredLogin.Response) Check(registeredLogin.Response.StatusCode == HttpStatusCode.OK, "SQLite-enrolled certificate logs in without a static configuration binding");
    using var fileChallengeResponse = await tlsNoCertificate.PostAsJsonAsync(httpsUrl + "/bff/auth/file-certificate/challenge", new { });
    Check(fileChallengeResponse.StatusCode == HttpStatusCode.OK, "PFX challenge through HTTPS Gateway without installed client certificate");
    using var fileChallenge = JsonDocument.Parse(await fileChallengeResponse.Content.ReadAsStringAsync());
    var fileSignature = userKey.SignData(Encoding.UTF8.GetBytes(fileChallenge.RootElement.GetProperty("payload").GetString()!), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    var fileProof = new { challengeId = fileChallenge.RootElement.GetProperty("id").GetString(), response = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(new {
        CertificateBase64 = Convert.ToBase64String(cert.RawData), SignatureBase64 = Convert.ToBase64String(fileSignature) })) };
    var browserProofIndex = Array.IndexOf(args, "--browser-proof-script");
    if (browserProofIndex >= 0)
    {
        var jsStart = new ProcessStartInfo("node") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var argument in new[] { args[browserProofIndex + 1], "--proof", Path.Combine(trustRoot, ".local", "test-client.json"),
            fileProof.challengeId!, fileChallenge.RootElement.GetProperty("payload").GetString()!, fileChallenge.RootElement.GetProperty("expiresAt").GetString()! }) jsStart.ArgumentList.Add(argument);
        using var javascript = Process.Start(jsStart)!;
        var jsOutput = javascript.StandardOutput.ReadToEndAsync();
        var jsErrors = javascript.StandardError.ReadToEndAsync();
        using var jsTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try { await javascript.WaitForExitAsync(jsTimeout.Token); }
        catch { javascript.Kill(entireProcessTree: true); throw; }
        Check(javascript.ExitCode == 0, "Browser PFX implementation signs real TrustService challenge locally");
        using var jsProof = JsonDocument.Parse(await jsOutput);
        fileProof = new { challengeId = jsProof.RootElement.GetProperty("challengeId").GetString(), response = jsProof.RootElement.GetProperty("response").GetString()! };
        await jsErrors;
    }
    using var fileLogin = await tlsNoCertificate.PostAsJsonAsync(httpsUrl + "/bff/auth/file-certificate/login", fileProof);
    Check(fileLogin.StatusCode == HttpStatusCode.OK, "PFX signed proof through Gateway resolves actual user and issues JWT");
    using var fileResult = JsonDocument.Parse(await fileLogin.Content.ReadAsStringAsync());
    var fileJwt = new JwtSecurityTokenHandler().ReadJwtToken(fileResult.RootElement.GetProperty("accessToken").GetString());
    Check(fileResult.RootElement.GetProperty("tokenType").GetString() == "Bearer" && fileJwt.Subject == userId.ToString(), "PFX login keeps the selected certificate user's identity");
    using var fileReplay = await tlsNoCertificate.PostAsJsonAsync(httpsUrl + "/bff/auth/file-certificate/login", fileProof);
    Check(fileReplay.StatusCode == HttpStatusCode.Unauthorized, "PFX proof replay rejected through Gateway");
    using var privateUpload = await tlsNoCertificate.PostAsJsonAsync(httpsUrl + "/bff/auth/file-certificate/login", new { fileProof.challengeId, fileProof.response, password = "never-allowed", pfx = "never-allowed" });
    Check(privateUpload.StatusCode == HttpStatusCode.BadRequest, "PFX and password fields are rejected by Gateway proof contract");
    using var oversizedProof = await tlsNoCertificate.PostAsync(httpsUrl + "/bff/auth/file-certificate/login", new StringContent(new string('x', 50000), Encoding.UTF8, "application/json"));
    Check(oversizedProof.StatusCode == HttpStatusCode.RequestEntityTooLarge, "Oversized PFX proof rejected before forwarding");
    using var plainChallenge = await http.PostAsJsonAsync(gatewayUrl + "/bff/auth/file-certificate/challenge", new { });
    Check(plainChallenge.StatusCode == HttpStatusCode.BadRequest, "PFX challenge requires HTTPS");
    gatewayBuilder.Configuration["GatewayCertificateLogin:Enabled"] = "false";
    using var disabledFileLogin = await tlsNoCertificate.PostAsJsonAsync(httpsUrl + "/bff/auth/file-certificate/challenge", new { });
    Check(disabledFileLogin.StatusCode == HttpStatusCode.NotFound, "PFX route disabled when test authentication is off");
    gatewayBuilder.Configuration["GatewayCertificateLogin:Enabled"] = "true";
    var fileLoginEnvironment = gateway.Services.GetRequiredService<IHostEnvironment>();
    fileLoginEnvironment.EnvironmentName = "Production";
    using var productionFileLogin = await tlsNoCertificate.PostAsJsonAsync(httpsUrl + "/bff/auth/file-certificate/challenge", new { });
    Check(productionFileLogin.StatusCode == HttpStatusCode.NotFound, "PFX test route unavailable in Production");
    fileLoginEnvironment.EnvironmentName = "Development";
    using var tls = new HttpClient(TlsHandler(true));
    using var browserLoginRequest = new HttpRequestMessage(HttpMethod.Post, httpsUrl + "/bff/auth/certificate-login") { Content = JsonContent.Create(new { }) };
    browserLoginRequest.Headers.Add("Origin", "https://localhost:8443");
    using var browserLogin = await tls.SendAsync(browserLoginRequest);
    Check(browserLogin.StatusCode == HttpStatusCode.OK, "Real TLS client certificate -> signed Gateway proof -> TrustService JWT");
    using var browserResult = JsonDocument.Parse(await browserLogin.Content.ReadAsStringAsync());
    Check(browserResult.RootElement.GetProperty("tokenType").GetString() == "Bearer" && browserResult.RootElement.GetProperty("expiresInSeconds").GetInt32() > 0,
        "Certificate login response matches Angular contract");
    Check(browserLogin.Headers.GetValues("Access-Control-Allow-Credentials").Single() == "true", "Explicit credentialed CORS origin");
    using var forgedGatewayProof = await http.PostAsJsonAsync(apiUrl + "/internal/auth/gateway-mtls", new {
        certificateBase64 = Convert.ToBase64String(cert.RawData), timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
        nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)), mac = Convert.ToBase64String(new byte[32]) });
    Check(forgedGatewayProof.StatusCode == HttpStatusCode.Unauthorized, "Public certificate without signed Gateway proof rejected");
    var gatewayTimestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var gatewayNonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    var gatewayCert = Convert.ToBase64String(cert.RawData);
    var gatewayMessage = "TrustService.Mtls.v1\n" + gatewayTimestamp + "\n" + gatewayNonce + "\n" + gatewayCert;
    var gatewayMacSecret = identityConfig.RootElement.GetProperty("GatewayMtls").GetProperty("ServiceSecret").GetString()!;
    var signedProof = new { certificateBase64 = gatewayCert, timestamp = gatewayTimestamp, nonce = gatewayNonce,
        mac = Convert.ToBase64String(HMACSHA256.HashData(Encoding.UTF8.GetBytes(gatewayMacSecret), Encoding.UTF8.GetBytes(gatewayMessage))) };
    using var signedGatewayProof = await http.PostAsJsonAsync(apiUrl + "/internal/auth/gateway-mtls", signedProof);
    using var repeatedGatewayProof = await http.PostAsJsonAsync(apiUrl + "/internal/auth/gateway-mtls", signedProof);
    Check(signedGatewayProof.StatusCode == HttpStatusCode.OK && repeatedGatewayProof.StatusCode == HttpStatusCode.Unauthorized,
        "Signed mTLS delegation proof is single-use");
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
    userActive = true; actorActive = true; omitActorStatus = false;
    using var revokeCertificate = await Manage(HttpMethod.Delete, "/" + registeredFingerprint, null, "Service " + managementToken);
    Check(revokeCertificate.StatusCode == HttpStatusCode.NoContent, "Administrator revokes a registered certificate through Gateway");
    var revokedLogin = await Login(registryCertificate);
    using (revokedLogin.Response) Check(revokedLogin.Response.StatusCode == HttpStatusCode.Unauthorized, "Revoked registry certificate cannot authenticate again");
} finally { if (!api.HasExited) api.Kill(entireProcessTree: true); await api.WaitForExitAsync(); }
await gateway.StopAsync(); await fixture.StopAsync();
static void Check(bool success, string description) { if (!success) throw new Exception(description); Console.WriteLine("PASS " + description); }
} catch (Exception ex) { Console.Error.WriteLine(ex.GetType().Name + ": " + ex.Message + " " + ex.InnerException?.Message + " " + ex.InnerException?.InnerException?.Message); Environment.ExitCode = 1; }
