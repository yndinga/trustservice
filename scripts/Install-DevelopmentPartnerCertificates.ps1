param([string]$BatchDirectory = (Join-Path $PSScriptRoot '../.local/partenaires-test'))
# Manual installation on a workstation authorized to impersonate all test partners.
$ErrorActionPreference = 'Stop'
$clients = Join-Path $BatchDirectory 'clients'
$directories = @(Get-ChildItem -LiteralPath $clients -Directory)
if ($directories.Count -eq 0) { throw 'Aucun certificat utilisateur dans ce lot.' }
foreach ($directory in $directories) {
    & (Join-Path $PSScriptRoot 'Install-DevelopmentUserCertificate.ps1') -Directory $directory.FullName
}
Write-Output "$($directories.Count) certificats de test installés pour votre compte Windows. Fermer complètement puis rouvrir le navigateur."
