#Requires -Version 7.0
param([string]$GatewayUrl = 'https://srv-guot-cont.gumar.local:5000')
$ErrorActionPreference = 'Stop'
$uri = [Uri]$GatewayUrl
if ($uri.Scheme -ne 'https' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or $uri.AbsolutePath -ne '/') { throw 'URL HTTPS de la Gateway requise, sans chemin ni identifiants.' }
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$directory = Join-Path $root '.local/stable-authority'
if (Test-Path -LiteralPath $directory) { throw 'Une autorité stable existe déjà : elle est conservée. Utiliser New-StableDevelopmentCertificate.ps1.' }
New-Item -ItemType Directory -Path $directory | Out-Null
$identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$owner = (Get-Acl -LiteralPath $root).Owner
& icacls.exe $directory /inheritance:r /grant:r "${identity}:(OI)(CI)F" "${owner}:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Protection du dossier administrateur impossible.' }
$server = New-Item -ItemType Directory -Path (Join-Path $directory 'server')
$key = [Security.Cryptography.RSA]::Create(4096)
$certificate = $null
try {
    $now = [DateTimeOffset]::UtcNow
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=SEG Stable Development User CA', $key,
        [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $true, 0, $true))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign, $true))
    $certificate = $request.CreateSelfSigned($now.AddMinutes(-5), $now.AddYears(1))
    $password = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(48))
    $managementToken = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(48))
    $pfx = Join-Path $directory 'authority.pfx'
    [IO.File]::WriteAllBytes($pfx, $certificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $password))
    [IO.File]::WriteAllBytes((Join-Path $server 'stable-development-ca.cer'), $certificate.RawData)
    @{ PfxPath = $pfx; PfxPassword = $password; ExpiresAt = $certificate.NotAfter.ToUniversalTime().ToString('o') } |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $directory 'issuer.json') -Encoding utf8
    @{ GatewayUrl = $uri.AbsoluteUri.TrimEnd('/'); ManagementToken = $managementToken } |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $directory 'management.json') -Encoding utf8
    @{ DevelopmentCertificate = @{ AdditionalRootCertificatePaths = @('/run/trust/stable-development-ca.cer') };
       CertificateRegistry = @{ Enabled = $true; DatabasePath = '/var/lib/trustservice/certificates.db'; ManagementToken = $managementToken; AllowHttpInDevelopment = $true } } |
        ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $server 'setup-registry.patch.json') -Encoding utf8
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Apply-DevelopmentCertificatePatch.py') -Destination $server
    Write-Output "Autorité stable créée dans $directory."
    Write-Output 'Transférer une seule fois le sous-dossier server. Conserver authority.pfx, issuer.json et management.json sur le poste administrateur et dans une sauvegarde protégée.'
} finally { if ($certificate) { $certificate.Dispose() }; $key.Dispose() }
