#Requires -Version 7.0
param(
    [Parameter(Mandatory)][string]$UsersPath,
    [string]$OutputName = ('users-' + (Get-Date -Format 'yyyyMMdd-HHmmss')),
    [ValidateRange(1, 90)][int]$ValidDays = 30,
    # Mot de passe commun des PFX de test ; vide = mot de passe aléatoire par certificat.
    [string]$PfxPassword = ''
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Get-DevelopmentCertificateFolderName.ps1')
$trustRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if ($OutputName -notmatch '^[a-zA-Z0-9_-]+$') { throw 'Nom de lot invalide.' }
$users = @(Get-Content -LiteralPath $UsersPath -Raw | ConvertFrom-Json)
if ($users.Count -lt 1) { throw 'Au moins un utilisateur est requis.' }
$seen = @{}
foreach ($user in $users) {
    if ([string]::IsNullOrWhiteSpace($user.DisplayName) -or $user.DisplayName.Length -gt 150) { throw 'DisplayName est requis (150 caractères maximum).' }
    foreach ($field in @('UserId', 'ActorId', 'OrganisationId')) {
        $id = [Guid]::Empty
        if (-not [Guid]::TryParse([string]$user.$field, [ref]$id) -or $id -eq [Guid]::Empty) { throw "Identifiant $field invalide." }
    }
    $id = ([Guid]$user.UserId).ToString()
    if ($seen.ContainsKey($id)) { throw 'Un utilisateur apparaît plusieurs fois.' }
    $seen[$id] = $true
}
$bundle = Join-Path $trustRoot '.local/portainer'
if (-not (Test-Path -LiteralPath (Join-Path $bundle 'https-ca.cer') -PathType Leaf)) { throw 'CA HTTPS absente du bundle source.' }
$api = Get-Content -LiteralPath (Join-Path $bundle 'trustservice-development.json') -Raw | ConvertFrom-Json -AsHashtable
$gateway = Get-Content -LiteralPath (Join-Path $bundle 'gateway-development.json') -Raw | ConvertFrom-Json -AsHashtable
$gateway.GatewayCertificateLogin.RequestTlsClientCertificate = $false
if (-not $api.GatewayMtls.Enabled -or -not $api.DevelopmentCertificate.Enabled -or -not $gateway.GatewayCertificateLogin.Enabled) {
    throw 'Le bundle source doit déjà être configuré pour la connexion par certificat en développement.'
}
$output = Join-Path $trustRoot ('.local/' + $OutputName)
if (Test-Path -LiteralPath $output) { throw 'Le dossier du lot existe déjà et sera conservé.' }
New-Item -ItemType Directory -Path $output | Out-Null
$identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$owner = (Get-Acl -LiteralPath $trustRoot).Owner
& icacls.exe $output /inheritance:r /grant:r "${identity}:(OI)(CI)F" "${owner}:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Protection du lot impossible.' }
$server = New-Item -ItemType Directory -Path (Join-Path $output 'server')
$clients = New-Item -ItemType Directory -Path (Join-Path $output 'clients')
$now = [DateTimeOffset]::UtcNow
$rootKey = [Security.Cryptography.RSA]::Create(3072)
$root = $null
try {
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
        "CN=TrustService Test Users $OutputName", $rootKey,
        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
        [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign, $true))
    $root = $request.CreateSelfSigned($now.AddMinutes(-5), $now.AddDays($ValidDays + 1))
    $rootBytes = $root.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    [IO.File]::WriteAllBytes((Join-Path $server 'development-ca.cer'), $rootBytes)
    $bindings = @{}
    $folderNames = @{}
    foreach ($user in $users) {
        $id = ([Guid]$user.UserId).ToString()
        $folderName = Get-DevelopmentCertificateFolderName -DisplayName $user.DisplayName
        if ($folderNames.ContainsKey($folderName)) { $folderName += ' -- ' + $id }
        if ($folderNames.ContainsKey($folderName)) { throw 'Nom de dossier utilisateur dupliqué.' }
        $folderNames[$folderName] = $true
        $directory = New-Item -ItemType Directory -Path (Join-Path $clients $folderName)
        $key = [Security.Cryptography.RSA]::Create(3072)
        $issued = $null; $certificate = $null
        try {
            # Quote and escape the name so punctuation cannot introduce another RDN.
            $name = 'CN="' + ([string]$user.DisplayName).Replace('"', '""') + '"'
            $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
                $name, $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
            $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
            $oids = [Security.Cryptography.OidCollection]::new()
            $null = $oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.2'))
            $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $true))
            $issued = $request.Create($root, $now.AddMinutes(-5), $now.AddDays($ValidDays), [Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
            $certificate = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($issued, $key)
            $certificate.FriendlyName = 'TEST SEG - ' + $user.DisplayName
            $password = if ($PfxPassword) { $PfxPassword } else { [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)) }
            [IO.File]::WriteAllBytes((Join-Path $directory 'user.pfx'), $certificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $password))
            [IO.File]::WriteAllBytes((Join-Path $directory 'development-ca.cer'), $rootBytes)
            Copy-Item -LiteralPath (Join-Path $bundle 'https-ca.cer') -Destination $directory
            $fingerprint = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData))
            $bindings[$fingerprint] = @{ UserId = $id; ActorId = ([Guid]$user.ActorId).ToString(); OrganisationId = ([Guid]$user.OrganisationId).ToString() }
            @{ DisplayName = $user.DisplayName; UserId = $id; PfxPassword = $password; Sha256Thumbprint = $fingerprint;
                ExpiresAt = $certificate.NotAfter.ToUniversalTime().ToString('o') } |
                ConvertTo-Json | Set-Content -LiteralPath (Join-Path $directory 'client.json') -Encoding utf8
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Install-DevelopmentUserCertificate.ps1') -Destination $directory
        }
        finally {
            if ($certificate) { $certificate.Dispose() }; if ($issued) { $issued.Dispose() }; $key.Dispose()
        }
    }
    $api.CertificateUsers = @{ Bindings = $bindings }
    $api | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $server 'trustservice-development.json') -Encoding utf8
    $gateway | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $server 'gateway-development.json') -Encoding utf8
    Write-Output "Lot créé : $output"
    Write-Output "$($users.Count) certificats utilisateurs créés. Aucun magasin Windows ni configuration active modifié."
}
finally { if ($root) { $root.Dispose() }; $rootKey.Dispose() }
