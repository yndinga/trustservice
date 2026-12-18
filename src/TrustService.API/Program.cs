using System.Security.Cryptography;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.IdentityModel.Tokens;
using TrustService.Application;
using TrustService.Infrastructure.Actors;
using TrustService.Infrastructure.PKBox;
using TrustService.Infrastructure.Tokens;
using TrustService.API.Endpoints;
var builder = WebApplication.CreateBuilder(args);
if (builder.Environment.IsDevelopment()) {
    builder.Configuration.AddJsonFile("appsettings.Local.json", optional: true, reloadOnChange: false);
    builder.Configuration.AddEnvironmentVariables();
    builder.Configuration.AddCommandLine(args);
}
var developmentCertificateEnabled = builder.Configuration.GetValue<bool>("DevelopmentCertificate:Enabled");
if (developmentCertificateEnabled && !builder.Environment.IsDevelopment())
    throw new InvalidOperationException("Les certificats de test sont interdits hors Development.");
var issuer = builder.Configuration["Jwt:Issuer"] ?? throw new InvalidOperationException("Jwt:Issuer requis");
var audience = builder.Configuration["Jwt:Audience"] ?? throw new InvalidOperationException("Jwt:Audience requis");
using var rsa = RSA.Create(3072);
var keyPath = builder.Configuration["Jwt:PrivateKeyPath"];
if (!string.IsNullOrWhiteSpace(keyPath)) rsa.ImportFromPem(File.ReadAllText(keyPath));
else if (!builder.Environment.IsDevelopment()) throw new InvalidOperationException("Clé JWT persistante requise hors Development.");
if (rsa.KeySize < 2048) throw new InvalidOperationException("Clé RSA trop courte.");
var key = new RsaSecurityKey(rsa) { KeyId = Base64UrlEncoder.Encode(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo())) };
var jwt = new JwtIssuer(key, issuer, audience, developmentCertificateEnabled ? "DEVELOPMENT_CERTIFICATE" : "PKBOX_PKI");
builder.Services.AddSingleton(jwt);
builder.Services.AddSingleton<ITokenIssuer>(jwt);
builder.Services.Configure<PkBoxOptions>(builder.Configuration.GetSection("PkBox"));
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<ChallengeStore>();
builder.Services.AddHttpClient<IPkBoxClient, PkBoxClient>()
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
builder.Services.Configure<DevelopmentCertificateOptions>(builder.Configuration.GetSection("DevelopmentCertificate"));
if (developmentCertificateEnabled) builder.Services.AddScoped<IPkBoxAuthentication, DevelopmentCertificateAuthentication>();
else builder.Services.AddScoped<IPkBoxAuthentication, PkBoxAdapter>();
builder.Services.AddScoped<IPkBoxSignature, PkBoxAdapter>();
builder.Services.AddScoped<IActorsDirectory, ActorsDirectory>();
builder.Services.Configure<CertificateUserOptions>(builder.Configuration.GetSection("CertificateUsers"));
builder.Services.Configure<CertificateRegistryOptions>(builder.Configuration.GetSection("CertificateRegistry"));
builder.Services.AddSingleton<CertificateRegistry>();
builder.Services.Configure<ActorsGatewayOptions>(builder.Configuration.GetSection("ActorsGateway"));
builder.Services.AddHttpClient<UsersGatewayClient>()
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
builder.Services.AddHttpClient<ActorStatusGatewayClient>()
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
builder.Services.AddScoped<AuthenticationService>();
builder.Services.AddSingleton<GatewayMtlsReplayCache>();
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o => {
    o.MapInboundClaims = false;
    o.TokenValidationParameters = new() { ValidateIssuer = true, ValidIssuer = issuer, ValidateAudience = true, ValidAudience = audience, ValidateLifetime = true, RequireExpirationTime = true, RequireSignedTokens = true, ValidateIssuerSigningKey = true, IssuerSigningKey = key, ValidAlgorithms = [SecurityAlgorithms.RsaSha256], ClockSkew = TimeSpan.FromSeconds(30) };
});
builder.Services.AddAuthorizationBuilder().AddPolicy("Signature", p => p.RequireClaim("permissions", "SIGNATURE.CREATE")).AddPolicy("Verify", p => p.RequireClaim("permissions", "SIGNATURE.VERIFY"));
builder.Services.AddRateLimiter(o => {
    o.RejectionStatusCode = 429;
    o.AddPolicy("auth", ctx => RateLimitPartition.GetFixedWindowLimiter(ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown", _ => new FixedWindowRateLimiterOptions { PermitLimit = 20, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
    o.AddPolicy("certificate-management", ctx => RateLimitPartition.GetFixedWindowLimiter(ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown", _ => new FixedWindowRateLimiterOptions { PermitLimit = 60, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
});
builder.Services.AddProblemDetails();
builder.Services.AddOpenApi();
builder.Services.AddHealthChecks();
var app = builder.Build();
app.Services.GetRequiredService<CertificateRegistry>().Initialize();
app.UseExceptionHandler();
app.Use(async (ctx, next) => {
    try { await next(ctx); }
    catch (AuthenticationRejectedException) { await Results.Problem(statusCode: 401, title: "Authentification refusée").ExecuteAsync(ctx); }
    catch (IntegrationUnavailableException) { await Results.Problem(statusCode: 503, title: "Intégration indisponible").ExecuteAsync(ctx); }
});
app.UseAuthentication(); app.UseAuthorization(); app.UseRateLimiter();
if (app.Environment.IsDevelopment()) app.MapOpenApi();
app.MapHealthChecks("/health/live").AllowAnonymous();
app.MapGet("/.well-known/jwks.json", () => jwt.Jwks()).AllowAnonymous();
app.MapAuthenticationEndpoints(); app.MapSignatureEndpoints();
app.MapGatewayMtls();
app.MapCertificateRegistry();
app.Run();
