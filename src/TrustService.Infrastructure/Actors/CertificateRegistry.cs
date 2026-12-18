using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using TrustService.Application;

namespace TrustService.Infrastructure.Actors;

public sealed class CertificateRegistryOptions
{
    public bool Enabled { get; set; }
    public string DatabasePath { get; set; } = "";
    public string ManagementToken { get; set; } = "";
    public bool AllowHttpInDevelopment { get; set; }
}

public sealed record RegisteredCertificate(string Fingerprint, CertificateUserBinding Binding,
    string CertificateBase64, DateTimeOffset ExpiresAt, bool Revoked);

public sealed class CertificateRegistry(IOptions<CertificateRegistryOptions> settings, IHostEnvironment environment)
{
    private readonly object gate = new();
    private bool initialized;
    public bool Enabled => settings.Value.Enabled;

    public void Initialize()
    {
        if (!Enabled) return;
        lock (gate)
        {
            if (initialized) return;
            var options = settings.Value;
            if (!environment.IsDevelopment() || !Path.IsPathFullyQualified(options.DatabasePath) ||
                options.ManagementToken.Length is < 32 or > 256)
                throw new InvalidOperationException("Registre de test : Development, chemin persistant absolu et secret d'administration requis.");
            Directory.CreateDirectory(Path.GetDirectoryName(options.DatabasePath)!);
            using var connection = Open();
            using var command = connection.CreateCommand();
            command.CommandText = """
                CREATE TABLE IF NOT EXISTS Certificates (
                    Fingerprint TEXT PRIMARY KEY COLLATE NOCASE,
                    UserId TEXT NOT NULL, ActorId TEXT NOT NULL, OrganisationId TEXT NOT NULL,
                    CertificateBase64 TEXT NOT NULL, ExpiresAt INTEGER NOT NULL,
                    CreatedAt INTEGER NOT NULL, Revoked INTEGER NOT NULL DEFAULT 0 CHECK (Revoked IN (0,1))
                );
                """;
            command.ExecuteNonQuery();
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(options.DatabasePath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            initialized = true;
        }
    }

    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder {
            DataSource = settings.Value.DatabasePath, Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false, DefaultTimeout = 5
        }.ToString());
        connection.Open();
        return connection;
    }

    public RegisteredCertificate? Find(string fingerprint)
    {
        if (!Enabled) return null;
        Initialize();
        try
        {
            using var connection = Open();
            return Find(connection, fingerprint);
        }
        catch (SqliteException) { throw new IntegrationUnavailableException("Registre de certificats indisponible."); }
    }

    private static RegisteredCertificate? Find(SqliteConnection connection, string fingerprint)
    {
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT Fingerprint,UserId,ActorId,OrganisationId,CertificateBase64,ExpiresAt,Revoked FROM Certificates WHERE Fingerprint=$fingerprint";
        command.Parameters.AddWithValue("$fingerprint", fingerprint);
        using var reader = command.ExecuteReader();
        return reader.Read() ? new(reader.GetString(0),
            new(Guid.Parse(reader.GetString(1)), Guid.Parse(reader.GetString(2)), Guid.Parse(reader.GetString(3))),
            reader.GetString(4), DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(5)), reader.GetInt64(6) != 0) : null;
    }

    // A duplicate is idempotent only for the same active certificate and identity. No implicit reactivation/rebinding.
    public bool Register(RegisteredCertificate certificate)
    {
        if (!Enabled) throw new IntegrationUnavailableException("Registre désactivé.");
        Initialize();
        try
        {
            using var connection = Open();
            using var command = connection.CreateCommand();
            command.CommandText = """
                INSERT INTO Certificates(Fingerprint,UserId,ActorId,OrganisationId,CertificateBase64,ExpiresAt,CreatedAt)
                VALUES($fingerprint,$user,$actor,$organisation,$certificate,$expires,$created)
                ON CONFLICT(Fingerprint) DO NOTHING;
                """;
            command.Parameters.AddWithValue("$fingerprint", certificate.Fingerprint.ToUpperInvariant());
            command.Parameters.AddWithValue("$user", certificate.Binding.UserId.ToString());
            command.Parameters.AddWithValue("$actor", certificate.Binding.ActorId.ToString());
            command.Parameters.AddWithValue("$organisation", certificate.Binding.OrganisationId.ToString());
            command.Parameters.AddWithValue("$certificate", certificate.CertificateBase64);
            command.Parameters.AddWithValue("$expires", certificate.ExpiresAt.ToUnixTimeSeconds());
            command.Parameters.AddWithValue("$created", DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            command.ExecuteNonQuery();
            var stored = Find(connection, certificate.Fingerprint);
            return stored is not null && !stored.Revoked && stored.Binding == certificate.Binding && stored.CertificateBase64 == certificate.CertificateBase64;
        }
        catch (SqliteException) { throw new IntegrationUnavailableException("Enregistrement du certificat indisponible."); }
    }

    public bool Revoke(string fingerprint)
    {
        if (!Enabled) return false;
        Initialize();
        try
        {
            using var connection = Open();
            using var command = connection.CreateCommand();
            command.CommandText = "UPDATE Certificates SET Revoked=1 WHERE Fingerprint=$fingerprint";
            command.Parameters.AddWithValue("$fingerprint", fingerprint);
            return command.ExecuteNonQuery() != 0;
        }
        catch (SqliteException) { throw new IntegrationUnavailableException("Révocation du certificat indisponible."); }
    }
}
