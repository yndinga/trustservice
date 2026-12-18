#Requires -Version 7.0
param([Parameter(Mandatory)][string]$ClientDirectory,
    [string]$AuthorityDirectory = (Join-Path $PSScriptRoot '../.local/stable-authority'))
$ErrorActionPreference = 'Stop'
$management = Get-Content -LiteralPath (Join-Path $AuthorityDirectory 'management.json') -Raw | ConvertFrom-Json
$uri = [Uri]$management.GatewayUrl
if ($uri.Scheme -ne 'https' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or $uri.AbsolutePath -ne '/') { throw 'Gateway HTTPS requise.' }
$manifestPath = Join-Path $ClientDirectory 'client.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$certificatePath = Join-Path $ClientDirectory 'user.cer'
$certificate = [Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificateFromFile($certificatePath)
try {
    $fingerprint = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($certificate.RawData))
    if ($fingerprint -ne $manifest.Sha256Thumbprint) { throw 'Le certificat ne correspond pas au manifeste.' }
    $body = @{ certificateBase64 = [Convert]::ToBase64String($certificate.RawData);
        userId = $manifest.UserId; actorId = $manifest.ActorId; organisationId = $manifest.OrganisationId } | ConvertTo-Json -Compress
    $headers = @{ Authorization = 'Service ' + $management.ManagementToken }
    try {
        $result = Invoke-RestMethod -Uri ($uri.AbsoluteUri.TrimEnd('/') + '/bff/admin/development-certificates') -Method Post -Headers $headers -ContentType 'application/json' -Body $body -TimeoutSec 35 -MaximumRedirection 0
    } catch {
        $status = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 'réseau/TLS' }
        throw "Enregistrement non effectué ($status). Le certificat local est conservé ; relancer ce script après vérification du serveur."
    }
    if ($result.fingerprint -ne $fingerprint) { throw 'Confirmation du serveur incohérente.' }
    $manifest | Add-Member -NotePropertyName RegisteredAt -NotePropertyValue ([DateTimeOffset]::UtcNow.ToString('o')) -Force
    $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $manifestPath -Encoding utf8
    Write-Output ('Certificat enregistré pour ' + $manifest.DisplayName + '. Aucun fichier de configuration serveur modifié.')
} finally { $certificate.Dispose() }
