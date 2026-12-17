#Requires -Version 7.0
param([Parameter(Mandatory)][string]$SnapshotPath,
      [string]$OutputPath = (Join-Path $PSScriptRoot '../.local/partner-certificate-users.json'))
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutputPath) { throw 'Le catalogue existe déjà ; utiliser un autre chemin.' }
$snapshot = Get-Content -LiteralPath $SnapshotPath -Raw | ConvertFrom-Json
$actors = @{}
foreach ($actor in $snapshot.actors) {
    if ($actors.ContainsKey([string]$actor.id)) { throw 'Acteur dupliqué dans le référentiel.' }
    $actors[[string]$actor.id] = $actor
}
$users = @(foreach ($user in $snapshot.users) {
    $actor = $actors[[string]$user.actorId]
    if ($actor.entiteType -ne 'PARTENAIRE' -or $actor.actif -ne 'Oui' -or $user.actif -ne 'Oui') { continue }
    if ([string]::IsNullOrWhiteSpace($user.actorId) -or [string]::IsNullOrWhiteSpace($user.organisationId)) { throw 'Rattachement incomplet.' }
    $name = (([string]$user.prenom + ' ' + [string]$user.nom).Trim() + ' - ' + $user.code).Trim()
    @{ DisplayName = $name; UserId = $user.id; ActorId = $user.actorId; OrganisationId = $user.organisationId }
})
if ($users.Count -eq 0) { throw 'Aucun utilisateur partenaire actif trouvé.' }
$users | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $OutputPath -Encoding utf8
Write-Output "$($users.Count) utilisateurs partenaires actifs exportés. Les clients et comptes inactifs sont exclus."
