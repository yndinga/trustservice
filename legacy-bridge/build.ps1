$ErrorActionPreference = 'Stop'
$bridgeRoot = $PSScriptRoot
$sdkPath = Join-Path $bridgeRoot '..\docs\GSMS\GUMA-GSMS-AV2\lib\pkboxclient.dll'
$outputDirectory = Join-Path $bridgeRoot 'bin'
New-Item -ItemType Directory -Force -Path $outputDirectory | Out-Null
$compilerPath = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $compilerPath /nologo /target:library "/out:$outputDirectory\TrustService.LegacyBridge.dll" /reference:System.Web.dll /reference:System.Web.Extensions.dll "/reference:$sdkPath" "$bridgeRoot\VerifyHandler.cs"
if ($LASTEXITCODE -ne 0) { throw 'Compilation du pont échouée.' }
Copy-Item -LiteralPath $sdkPath -Destination (Join-Path $outputDirectory 'pkboxclient.dll') -Force
