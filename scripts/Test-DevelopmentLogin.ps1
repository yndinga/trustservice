param([string]$TrustServiceUrl = 'http://localhost:5080')
$ErrorActionPreference = 'Stop'
$trustRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$manifest = Get-Content -LiteralPath (Join-Path $trustRoot '.local\test-client.json') -Raw | ConvertFrom-Json
$certificate = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadPkcs12FromFile(
    $manifest.PfxPath, $manifest.PfxPassword, [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
$key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
try {
    $challenge = Invoke-RestMethod -Method Post -Uri ($TrustServiceUrl.TrimEnd('/') + '/api/auth/challenge')
    $signature = $key.SignData([Text.Encoding]::UTF8.GetBytes($challenge.payload), [Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $proof = @{ CertificateBase64 = [Convert]::ToBase64String($certificate.RawData); SignatureBase64 = [Convert]::ToBase64String($signature) } | ConvertTo-Json -Compress
    $body = @{ challengeId = $challenge.id; response = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($proof)) } | ConvertTo-Json
    $token = Invoke-RestMethod -Method Post -Uri ($TrustServiceUrl.TrimEnd('/') + '/api/auth/login') -ContentType 'application/json' -Body $body
    # Keep bearer tokens in memory; show only the authenticated identity.
    Invoke-RestMethod -Uri ($TrustServiceUrl.TrimEnd('/') + '/api/auth/me') -Headers @{ Authorization = 'Bearer ' + $token.accessToken }
} finally { $key.Dispose(); $certificate.Dispose() }
