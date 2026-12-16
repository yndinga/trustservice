param([string]$ContainerGatewayUrl = 'http://apigateway:8080', [switch]$Update)
$ErrorActionPreference = 'Stop'
$trustRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$privateDirectory = Join-Path $trustRoot '.local'
$bundleDirectory = Join-Path $privateDirectory 'portainer'
if ((Test-Path -LiteralPath $bundleDirectory) -and -not $Update) { throw 'Le bundle existe déjà ; utiliser -Update pour le rafraîchir.' }
$apiSettings = Get-Content (Join-Path $trustRoot 'src\TrustService.API\appsettings.Local.json') -Raw | ConvertFrom-Json
$gatewayPath = Join-Path $trustRoot '..\ApiGateway\ApiGateway\appsettings.TrustService.Local.json'
if (-not (Test-Path -LiteralPath $gatewayPath)) { $gatewayPath = Join-Path $privateDirectory 'gateway-development.json' }
$gatewaySettings = Get-Content -LiteralPath $gatewayPath -Raw | ConvertFrom-Json
New-Item -ItemType Directory -Force -Path $bundleDirectory | Out-Null
$apiSettings.Jwt.PrivateKeyPath = '/run/trust/jwt-private.pem'
$apiSettings.DevelopmentCertificate.RootCertificatePath = '/run/trust/development-ca.cer'
$apiSettings.ActorsGateway.GatewayUrl = $ContainerGatewayUrl
$gatewaySettings.TrustServiceJwt.PublicKeyPath = '/run/trust/jwt-public.pem'
if ($null -ne $gatewaySettings.GatewayCertificateLogin) {
    $gatewaySettings.GatewayCertificateLogin.TrustServiceUrl = 'http://trustservice:8080'
    $gatewaySettings.GatewayCertificateLogin.ClientRootCertificatePath = '/run/trust/development-ca.cer'
    $gatewaySettings.Kestrel.Endpoints.Https.Certificate.Path = '/run/trust/gateway-server.pfx'
    foreach ($fileName in @('gateway-server.pfx','https-ca.cer','server.crt','server.key')) {
        Copy-Item -LiteralPath (Join-Path $privateDirectory ('https\'+$fileName)) -Destination (Join-Path $bundleDirectory $fileName) -Force
    }
}
$apiSettings | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $bundleDirectory 'trustservice-development.json') -Encoding utf8
$gatewaySettings | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $bundleDirectory 'gateway-development.json') -Encoding utf8
foreach ($fileName in @('jwt-private.pem','jwt-public.pem','development-ca.cer')) {
    Copy-Item -LiteralPath (Join-Path $privateDirectory $fileName) -Destination (Join-Path $bundleDirectory $fileName)
}
Write-Output 'Bundle Portainer créé dans .local/portainer. Il contient des secrets : transférer séparément, jamais via Git.'
