# Run explicitly on the test user's workstation. This trusts the two development CAs for CurrentUser.
$ErrorActionPreference = 'Stop'
$trustRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$privateDirectory = Join-Path $trustRoot '.local'
$manifest = Get-Content (Join-Path $privateDirectory 'test-client.json') -Raw | ConvertFrom-Json
$password = ConvertTo-SecureString -String $manifest.PfxPassword -AsPlainText -Force
Import-Certificate -FilePath (Join-Path $privateDirectory 'https\https-ca.cer') -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
Import-Certificate -FilePath (Join-Path $privateDirectory 'development-ca.cer') -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
Import-PfxCertificate -FilePath $manifest.PfxPath -Password $password -CertStoreLocation Cert:\CurrentUser\My | Out-Null
Write-Output 'Autorités de test et certificat utilisateur installés pour CurrentUser. Redémarrer le navigateur.'
