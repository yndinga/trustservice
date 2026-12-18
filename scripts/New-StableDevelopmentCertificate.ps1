#Requires -Version 7.0
param([Parameter(Mandatory)][string]$UserCode,
    [string]$AuthorityDirectory = (Join-Path $PSScriptRoot '../.local/stable-authority'),
    [string]$SnapshotPath = (Join-Path $PSScriptRoot '../../OrganisationService/data/acteurs-snapshot.json'),
    [ValidateRange(1, 90)][int]$ValidDays = 30,
    [switch]$Offline)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Get-DevelopmentCertificateFolderName.ps1')
$snapshot = Get-Content -LiteralPath $SnapshotPath -Raw | ConvertFrom-Json
$users = @($snapshot.users | Where-Object { $_.code -eq $UserCode })
if ($users.Count -ne 1 -or $users[0].actif -ne 'Oui') { throw 'Utilisateur absent, ambigu ou inactif dans le référentiel.' }
$user = $users[0]
$actors = @($snapshot.actors | Where-Object { $_.id -eq $user.actorId -and $_.actif -eq 'Oui' })
if ($actors.Count -ne 1) { throw 'Acteur absent, ambigu ou inactif.' }
foreach ($value in @($user.id, $user.actorId, $user.organisationId)) { if ([Guid]$value -eq [Guid]::Empty) { throw 'Rattachement utilisateur incomplet.' } }
$issuer = Get-Content -LiteralPath (Join-Path $AuthorityDirectory 'issuer.json') -Raw | ConvertFrom-Json
$ca = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadPkcs12FromFile(
    $issuer.PfxPath, $issuer.PfxPassword, [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
$key = [Security.Cryptography.RSA]::Create(3072)
$issued = $null; $certificate = $null
try {
    $now = [DateTimeOffset]::UtcNow
    $expires = $now.AddDays($ValidDays)
    if ($ca.NotAfter.ToUniversalTime() -le $expires.UtcDateTime) { throw 'Autorité trop proche de son expiration : préparer son renouvellement avant de créer ce certificat.' }
    $displayName = ($user.prenom + ' ' + $user.nom + ' - ' + $user.code).Trim()
    $subject = 'CN="' + $displayName.Replace('"', '""') + '"'
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new($subject, $key,
        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
    $oids = [Security.Cryptography.OidCollection]::new(); $null = $oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.2'))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $true))
    $issued = $request.Create($ca, $now.AddMinutes(-5), $expires, [Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
    $certificate = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($issued, $key)
    $certificate.FriendlyName = 'TEST SEG - ' + $displayName
    $stamp = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $directory = Join-Path $AuthorityDirectory ('clients/' + (Get-DevelopmentCertificateFolderName $displayName) + '/' + $stamp)
    New-Item -ItemType Directory -Path $directory | Out-Null
    $password = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    $pfx = Join-Path $directory 'user.pfx'
    [IO.File]::WriteAllBytes($pfx, $certificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $password))
    [IO.File]::WriteAllBytes((Join-Path $directory 'user.cer'), $certificate.RawData)
    [IO.File]::WriteAllBytes((Join-Path $directory 'development-ca.cer'), $ca.RawData)
    @{ DisplayName = $displayName; UserCode = $user.code; UserId = $user.id; ActorId = $user.actorId; OrganisationId = $user.organisationId;
       PfxPath = [IO.Path]::GetFullPath($pfx); PfxPassword = $password;
       Sha256Thumbprint = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData));
       ExpiresAt = $certificate.NotAfter.ToUniversalTime().ToString('o') } |
        ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $directory 'client.json') -Encoding utf8
    Write-Output "Certificat créé : $directory"
    if ($Offline) { Write-Output 'Mode hors ligne : certificat non enregistré et non utilisable pour la connexion tant que le serveur ne le connaît pas.' }
    else { & (Join-Path $PSScriptRoot 'Register-StableDevelopmentCertificate.ps1') -ClientDirectory $directory -AuthorityDirectory $AuthorityDirectory }
} finally { if ($certificate) { $certificate.Dispose() }; if ($issued) { $issued.Dispose() }; $key.Dispose(); $ca.Dispose() }
