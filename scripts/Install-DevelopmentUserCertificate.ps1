param([string]$Directory = $PSScriptRoot)
# Run manually on the intended test workstation, once for each desired test account.
$ErrorActionPreference = 'Stop'
$manifest = Get-Content -LiteralPath (Join-Path $Directory 'client.json') -Raw | ConvertFrom-Json
$password = ConvertTo-SecureString -String $manifest.PfxPassword -AsPlainText -Force
Import-Certificate -FilePath (Join-Path $Directory 'https-ca.cer') -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
Import-Certificate -FilePath (Join-Path $Directory 'development-ca.cer') -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
Import-PfxCertificate -FilePath (Join-Path $Directory 'user.pfx') -Password $password -CertStoreLocation Cert:\CurrentUser\My | Out-Null
Write-Output ('Certificat de test installé : ' + $manifest.DisplayName)
Write-Output 'Fermer complètement le navigateur puis le rouvrir. Pour changer de certificat, une nouvelle session TLS peut être nécessaire.'
