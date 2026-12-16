param([string]$DnsName = 'srv-guot-cont.gumar.local')
$ErrorActionPreference = 'Stop'
if ($DnsName -notmatch '^[A-Za-z0-9.-]+$') { throw 'Nom DNS invalide.' }
$trustRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$privateDirectory = Join-Path $trustRoot '.local'
$httpsDirectory = Join-Path $privateDirectory 'https'
if (Test-Path -LiteralPath $httpsDirectory) { throw 'Les certificats HTTPS existent déjà et sont conservés.' }
$apiPath = Join-Path $trustRoot 'src\TrustService.API\appsettings.Local.json'
$gatewayPath = Join-Path $trustRoot '..\ApiGateway\ApiGateway\appsettings.TrustService.Local.json'
if (-not (Test-Path -LiteralPath $gatewayPath)) { $gatewayPath = Join-Path $privateDirectory 'gateway-development.json' }
$api = Get-Content -LiteralPath $apiPath -Raw | ConvertFrom-Json
$gateway = Get-Content -LiteralPath $gatewayPath -Raw | ConvertFrom-Json
New-Item -ItemType Directory -Path $httpsDirectory | Out-Null
# Grant only the executing account and the owner of the user's workspace, never Everyone.
$owner = (Get-Acl -LiteralPath $trustRoot).Owner
& icacls.exe $privateDirectory /grant:r "${owner}:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Droits du propriétaire indisponibles.' }
foreach ($path in @($apiPath,$gatewayPath)) { & icacls.exe $path /grant:r "${owner}:F" | Out-Null }
$now = [DateTimeOffset]::UtcNow
$caKey = [Security.Cryptography.RSA]::Create(3072)
$caRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=SEG HTTPS Development CA',$caKey,
    [Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
$caRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true,$false,0,$true))
$caRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign,$true))
$ca = $caRequest.CreateSelfSigned($now.AddMinutes(-5),$now.AddYears(1))
$key = [Security.Cryptography.RSA]::Create(3072)
$request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(('CN='+$DnsName),$key,
    [Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
$request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false,$false,0,$true))
$request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,$true))
$oids = [Security.Cryptography.OidCollection]::new(); $null=$oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
$request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids,$true))
$san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
$san.AddDnsName($DnsName); if ($DnsName -ne 'localhost') { $san.AddDnsName('localhost') }
$san.AddIpAddress([Net.IPAddress]::Loopback); $san.AddIpAddress([Net.IPAddress]::IPv6Loopback)
$request.CertificateExtensions.Add($san.Build())
$issued = $request.Create($ca,$now.AddMinutes(-5),$now.AddDays(30),[Security.Cryptography.RandomNumberGenerator]::GetBytes(16))
$server = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($issued,$key)
$password = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$macSecret = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(48))
$pfx = Join-Path $httpsDirectory 'gateway-server.pfx'
[IO.File]::WriteAllBytes($pfx,$server.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx,$password))
[IO.File]::WriteAllBytes((Join-Path $httpsDirectory 'https-ca.cer'),$ca.RawData)
[IO.File]::WriteAllText((Join-Path $httpsDirectory 'server.crt'),$server.ExportCertificatePem()+[Environment]::NewLine+$ca.ExportCertificatePem())
[IO.File]::WriteAllText((Join-Path $httpsDirectory 'server.key'),$key.ExportPkcs8PrivateKeyPem())
$gateway | Add-Member -Force NoteProperty Kestrel @{ Endpoints = @{ Http=@{Url='http://0.0.0.0:8080'}; Https=@{Url='https://0.0.0.0:5001';Certificate=@{Path=$pfx;Password=$password}} } }
$gateway | Add-Member -Force NoteProperty MTLS @{Enabled=$true;RequireForAllRoutes=$false;CheckRevocation=$false}
$gateway | Add-Member -Force NoteProperty GatewayCertificateLogin @{Enabled=$true;TrustServiceUrl='http://localhost:5080';ServiceSecret=$macSecret;
    AllowHttpInDevelopment=$true;ClientRootCertificatePath=(Join-Path $privateDirectory 'development-ca.cer')}
$gateway | Add-Member -Force NoteProperty Cors @{AllowedOrigins=@('http://localhost:4200','https://localhost:4200','https://localhost:8443',('https://'+$DnsName+':8443'))}
$api | Add-Member -Force NoteProperty GatewayMtls @{Enabled=$true;ServiceSecret=$macSecret;AllowHttpInDevelopment=$true}
$api | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $apiPath -Encoding utf8
$gateway | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $gatewayPath -Encoding utf8
$server.Dispose();$issued.Dispose();$key.Dispose();$ca.Dispose();$caKey.Dispose()
Write-Output 'HTTPS configuré pour Gateway :5001 et portail :8443. Aucun secret affiché, aucun magasin Windows modifié.'
