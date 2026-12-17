function Get-DevelopmentCertificateFolderName {
    param([Parameter(Mandatory)][string]$DisplayName)
    $name = ($DisplayName -replace '[<>:"/\\|?*\x00-\x1f]', '-') -replace '\s+', ' '
    $name = $name.Trim().TrimEnd('.')
    if ($name.Length -gt 120) { $name = $name.Substring(0, 120).Trim().TrimEnd('.') }
    if ([string]::IsNullOrWhiteSpace($name)) { throw 'Nom de dossier utilisateur vide.' }
    if ($name -match '^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(\.|$)') { $name = 'Utilisateur - ' + $name }
    return $name
}
