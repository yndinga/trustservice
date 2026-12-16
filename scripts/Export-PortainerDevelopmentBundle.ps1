param([string]$ContainerGatewayUrl = 'http://apigateway:8080')
$ErrorActionPreference = 'Stop'
$trustRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$privateDirectory = Join-Path $trustRoot '.local'
$bundleDirectory = Join-Path $privateDirectory 'portainer'
if (Test-Path -LiteralPath $bundleDirectory) { throw 'Le bundle existe déjà et est conservé.' }
$apiSettings = Get-Content (Join-Path $trustRoot 'src\TrustService.API\appsettings.Local.json') -Raw | ConvertFrom-Json
$gatewayPath = Join-Path $trustRoot '..\ApiGateway\ApiGateway\appsettings.TrustService.Local.json'
if (-not (Test-Path -LiteralPath $gatewayPath)) { $gatewayPath = Join-Path $privateDirectory 'gateway-development.json' }
$gatewaySettings = Get-Content -LiteralPath $gatewayPath -Raw | ConvertFrom-Json
New-Item -ItemType Directory -Path $bundleDirectory | Out-Null
$apiSettings.Jwt.PrivateKeyPath = '/run/trust/jwt-private.pem'
$apiSettings.DevelopmentCertificate.RootCertificatePath = '/run/trust/development-ca.cer'
$apiSettings.ActorsGateway.GatewayUrl = $ContainerGatewayUrl
$gatewaySettings.TrustServiceJwt.PublicKeyPath = '/run/trust/jwt-public.pem'
$apiSettings | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $bundleDirectory 'trustservice-development.json') -Encoding utf8
$gatewaySettings | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $bundleDirectory 'gateway-development.json') -Encoding utf8
foreach ($fileName in @('jwt-private.pem','jwt-public.pem','development-ca.cer')) {
    Copy-Item -LiteralPath (Join-Path $privateDirectory $fileName) -Destination (Join-Path $bundleDirectory $fileName)
}
Write-Output 'Bundle Portainer créé dans .local/portainer. Il contient des secrets : transférer séparément, jamais via Git.'
