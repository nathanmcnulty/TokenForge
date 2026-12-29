#Requires -Version 7.6
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('linux-x64','linux-arm64','win-x64','win-arm64','osx-x64','osx-arm64')][string]$Runtime,
 [string]$OutputPath=(Join-Path $PSScriptRoot '../dist/native'),[string]$Dotnet='dotnet',[switch]$NoRestore,[switch]$DevelopmentBuild)
$ErrorActionPreference='Stop'
$repo=Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot Copy-TokenForgePackageSource.ps1)
$OutputPath=Resolve-TokenForgePackagePath $OutputPath
if(-not $DevelopmentBuild){Assert-TokenForgePackageCheckout $repo}
$destination=Join-Path $OutputPath $Runtime
$project=Join-Path $repo 'native/TokenForge.Cli/TokenForge.Cli.csproj'
# A runtime-specific implicit restore would also target the portable catalog lock.
if(-not $NoRestore){
 & $Dotnet restore $project --locked-mode
 if($LASTEXITCODE){throw 'Native restore failed.'}
}
if(Test-Path $destination){Remove-Item $destination -Recurse -Force}
& $Dotnet publish $project --configuration Release --runtime $Runtime --self-contained true --output $destination '-p:RestoreLockedMode=true' '-p:IncludeNativeLibrariesForSelfExtract=true' '-p:EnableCompressionInSingleFile=true' '-p:DebugType=None' '-p:DebugSymbols=false' --nologo --no-restore
if($LASTEXITCODE){throw 'Native publish failed.'}
Copy-TokenForgePackageFiles -Package Native -SourceRoot $repo -DestinationRoot $destination
$null=& (Join-Path $PSScriptRoot 'Build-TokenForgeCredentials.ps1') -OutputPath (Join-Path $destination 'src/TokenForge/lib/net10.0') -Dotnet $Dotnet -NoRestore
$exe=Join-Path $destination $(if($Runtime.StartsWith('win-')){'tokenforge.exe'}else{'tokenforge'})
[pscustomobject]@{Runtime=$Runtime;Path=$exe;Sha256=(Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant();AuthenticationDependency='Passkey enrollment and implicit authentication adapters: PowerShell 7.6+; explicit Memory software-passkey token acquisition, software-passkey and browser profile login and persisted profile token get/cache/renewal/storage: native; scopes explain, profile create/show/forget-key/inspect-vault, logout, research report/weekly/backup/inspect-backup/restore-backup and token acquire including system-browser PKCE and local software passkey: native';EvidenceDependency='Bundled SQLite'}
