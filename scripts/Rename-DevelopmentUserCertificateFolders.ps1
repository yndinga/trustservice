param([string]$BatchDirectory = (Join-Path $PSScriptRoot '../.local/partenaires-test'))
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Get-DevelopmentCertificateFolderName.ps1')
$clients = (Resolve-Path -LiteralPath (Join-Path $BatchDirectory 'clients')).ProviderPath
$names = @{}
$plan = @(foreach ($directory in Get-ChildItem -LiteralPath $clients -Directory) {
    if ($directory.Parent.FullName -ne $clients) { throw 'Dossier hors du lot attendu.' }
    $manifest = Get-Content -LiteralPath (Join-Path $directory.FullName 'client.json') -Raw | ConvertFrom-Json
    $name = Get-DevelopmentCertificateFolderName -DisplayName $manifest.DisplayName
    if ($names.ContainsKey($name)) { $name += ' -- ' + ([Guid]$manifest.UserId).ToString() }
    if ($names.ContainsKey($name)) { throw 'Noms de dossiers ambigus.' }
    $names[$name] = $true
    if ($directory.Name -ne $name -and (Test-Path -LiteralPath (Join-Path $clients $name))) { throw 'Un dossier cible existe déjà.' }
    @{ Source = $directory.FullName; CurrentName = $directory.Name; Name = $name }
})
foreach ($item in $plan) {
    if ($item.CurrentName -ne $item.Name) { Rename-Item -LiteralPath $item.Source -NewName $item.Name }
}
Write-Output "$($plan.Count) dossiers utilisateurs nommés par nom et code. Certificats et associations conservés."
