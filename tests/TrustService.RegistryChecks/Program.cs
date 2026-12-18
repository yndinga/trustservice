using Microsoft.Extensions.Options;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.FileProviders;
using TrustService.Infrastructure.Actors;

var folder = Path.Combine(Path.GetTempPath(), "trust-registry-checks-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(folder);
var options = Options.Create(new CertificateRegistryOptions { Enabled = true, DatabasePath = Path.Combine(folder, "certificates.db"), ManagementToken = new string('X', 48) });
var environment = new EnvironmentStub();
var first = new CertificateRegistry(options, environment);
var binding = new CertificateUserBinding(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
var record = new RegisteredCertificate(new string('A', 64), binding, "public-certificate-fixture", DateTimeOffset.UtcNow.AddDays(1), false);
Check(first.Register(record), "Register a new certificate");
Check(first.Register(record), "Idempotent registration");
Check(!first.Register(record with { Binding = binding with { UserId = Guid.NewGuid() } }), "Cannot silently rebind an existing certificate");
var restarted = new CertificateRegistry(options, environment);
Check(restarted.Find(new string('a', 64))?.Binding == binding, "Registration survives a new service instance and case-insensitive lookup");
Check(restarted.Revoke(record.Fingerprint), "Revoke a registered certificate");
Check(new CertificateRegistry(options, environment).Find(record.Fingerprint)?.Revoked == true, "Revocation survives restart");
Check(!first.Register(record), "Registration cannot reactivate a revoked certificate");
Check(first.Find("' OR 1=1 --") is null, "Lookup uses bound SQL parameters");
Check(new CertificateRegistry(Options.Create(new CertificateRegistryOptions()), environment).Find(record.Fingerprint) is null, "Disabled registry preserves legacy configuration mode");
try { new CertificateRegistry(options, new EnvironmentStub { EnvironmentName = "Production" }).Initialize(); throw new Exception("Production accepted development registry"); }
catch (InvalidOperationException) { Console.WriteLine("PASS Development registry forbidden in Production"); }
Console.WriteLine("PASS SQLite registry checks complete");
// Only the isolated test directory, never application data.
if (!Path.GetFullPath(folder).StartsWith(Path.GetFullPath(Path.GetTempPath()), StringComparison.OrdinalIgnoreCase) ||
    !Path.GetFileName(folder).StartsWith("trust-registry-checks-", StringComparison.Ordinal)) throw new Exception("Unexpected test directory");
Directory.Delete(folder, recursive: true);
static void Check(bool result, string name) { if (!result) throw new Exception(name); Console.WriteLine("PASS " + name); }
sealed class EnvironmentStub : IHostEnvironment
{
    public string EnvironmentName { get; set; } = "Development";
    public string ApplicationName { get; set; } = "RegistryChecks";
    public string ContentRootPath { get; set; } = ".";
    public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
}
