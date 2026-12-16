param(
    [Parameter(Mandatory)][Guid]$UserId,
    [Parameter(Mandatory)][Guid]$ActorId,
    [Parameter(Mandatory)][Guid]$OrganisationId,
    [string]$GatewayUrl = 'http://localhost:5081',
    [string]$ActorsBaseUrl = 'http://localhost:8300'
)
$ErrorActionPreference = 'Stop'
$trustRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$privateDirectory = Join-Path $trustRoot '.local'
$manifestPath = Join-Path $privateDirectory 'test-client.json'
$apiLocalPath = Join-Path $trustRoot 'src\TrustService.API\appsettings.Local.json'
$gatewayLocalPath = Join-Path $trustRoot '..\ApiGateway\ApiGateway\appsettings.TrustService.Local.json'
if (-not (Test-Path -LiteralPath (Split-Path -Parent $gatewayLocalPath))) {
    $gatewayLocalPath = Join-Path $privateDirectory 'gateway-development.json'
}
if ((Test-Path -LiteralPath $manifestPath) -or (Test-Path -LiteralPath $apiLocalPath) -or (Test-Path -LiteralPath $gatewayLocalPath)) {
    throw 'Des éléments locaux existent déjà. Ils sont conservés ; utiliser une nouvelle destination ou les examiner avant régénération.'
}
New-Item -ItemType Directory -Force -Path $privateDirectory | Out-Null
$localIdentity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls.exe $privateDirectory /inheritance:r /grant:r "${localIdentity}:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Protection du dossier de clés impossible.' }
$now = [DateTimeOffset]::UtcNow
$rootKey = [Security.Cryptography.RSA]::Create(3072)
$rootRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=TrustService Development CA', $rootKey,
    [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
$rootRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
$rootRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
    [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign -bor [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::CrlSign, $true))
$rootCertificate = $rootRequest.CreateSelfSigned($now.AddMinutes(-5), $now.AddYears(1))
$userKey = [Security.Cryptography.RSA]::Create(3072)
$userRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=TrustService Development User', $userKey,
    [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
$userRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
$userRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
    [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
$serial = [Security.Cryptography.RandomNumberGenerator]::GetBytes(16)
$issued = $userRequest.Create($rootCertificate, $now.AddMinutes(-5), $now.AddDays(30), $serial)
$userCertificate = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($issued, $userKey)
$password = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$serviceToken = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(48))
$jwtKey = [Security.Cryptography.RSA]::Create(3072)
$rootPath = Join-Path $privateDirectory 'development-ca.cer'
$userPath = Join-Path $privateDirectory 'development-user.pfx'
$jwtPrivatePath = Join-Path $privateDirectory 'jwt-private.pem'
$jwtPublicPath = Join-Path $privateDirectory 'jwt-public.pem'
[IO.File]::WriteAllBytes($rootPath, $rootCertificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert))
[IO.File]::WriteAllBytes($userPath, $userCertificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $password))
[IO.File]::WriteAllText($jwtPrivatePath, $jwtKey.ExportPkcs8PrivateKeyPem())
[IO.File]::WriteAllText($jwtPublicPath, $jwtKey.ExportSubjectPublicKeyInfoPem())
$fingerprint = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($userCertificate.RawData))
$binding = @{}; $binding[$fingerprint] = @{ UserId = $UserId.ToString(); ActorId = $ActorId.ToString(); OrganisationId = $OrganisationId.ToString() }
$trustConfig = @{
    Jwt = @{ Issuer = 'https://trustservice.local.dev'; Audience = 'seg-api'; PrivateKeyPath = $jwtPrivatePath }
    DevelopmentCertificate = @{ Enabled = $true; RootCertificatePath = $rootPath }
    CertificateUsers = @{ Bindings = $binding }
    ActorsGateway = @{ GatewayUrl = $GatewayUrl; UsersPath = '/internal/trust/acteurs/utilisateurs'; ActorsPath = '/internal/trust/acteurs/acteurs';
        ServiceAuthenticationScheme = 'Service'; ServiceBearerToken = $serviceToken; AllowHttpInDevelopment = $true; TimeoutSeconds = 15 }
}
$gatewayConfig = @{
    TrustDirectory = @{ Enabled = $true; ServiceToken = $serviceToken; ActorsBaseUrl = $ActorsBaseUrl; AllowHttpInDevelopment = $true }
    TrustServiceJwt = @{ Enabled = $true; Issuer = 'https://trustservice.local.dev'; Audience = 'seg-api'; PublicKeyPath = $jwtPublicPath }
}
$trustConfig | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $apiLocalPath -Encoding utf8
$gatewayConfig | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $gatewayLocalPath -Encoding utf8
foreach ($configPath in @($apiLocalPath, $gatewayLocalPath)) {
    & icacls.exe $configPath /inheritance:r /grant:r "${localIdentity}:F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Protection des configurations locales impossible.' }
}
@{ PfxPath = $userPath; PfxPassword = $password; UserId = $UserId.ToString(); Sha256Thumbprint = $fingerprint;
    ExpiresAt = $userCertificate.NotAfter.ToUniversalTime().ToString('o') } |
    ConvertTo-Json | Set-Content -LiteralPath $manifestPath -Encoding utf8
$userCertificate.Dispose(); $issued.Dispose(); $userKey.Dispose(); $rootCertificate.Dispose(); $rootKey.Dispose(); $jwtKey.Dispose()
Write-Output 'Certificats de test, clé JWT et configurations locales créés. Aucun magasin système modifié. Aucun secret affiché.'
