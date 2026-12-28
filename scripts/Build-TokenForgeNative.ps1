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
$null=New-Item -ItemType Directory (Join-Path $destination src),(Join-Path $destination scripts) -Force
Copy-TokenForgePackageSource -SourceRoot $repo -DestinationRoot $destination -Prefix src/TokenForge
$null=& (Join-Path $PSScriptRoot 'Build-TokenForgeCredentials.ps1') -OutputPath (Join-Path $destination 'src/TokenForge/lib/net10.0') -Dotnet $Dotnet -NoRestore
# Explicit offline operator entry points and their local dependencies; no CI worker or workflow scripts.
foreach($name in @('Invoke-TokenForgePublicHealth.ps1','Sync-TokenForgePublicHealth.ps1','Test-TokenForgePublicContribution.ps1','TokenForgePublicHealth.ps1','TokenForgePublicHealthSync.ps1','tokenforge.ps1','TokenForgeCiState.ps1','Invoke-TokenForge.ps1','Export-TokenForgeMaintenanceBackup.ps1','Get-TokenForgeCollectorStatus.ps1','Invoke-TokenForgeDiscoveryRun.ps1','Invoke-TokenForgeInventory.ps1','TokenForgeDiscoveryCandidate.ps1','Test-TokenForgeOfflinePackage.ps1')){Copy-Item (Join-Path $PSScriptRoot $name) (Join-Path $destination scripts)}
Copy-Item (Join-Path $repo THIRD-PARTY-NOTICES.md) $destination
Copy-Item (Join-Path $repo docs/native-cli.md) (Join-Path $destination README.md)
$null=New-Item -ItemType Directory (Join-Path $destination examples) -Force
Copy-Item (Join-Path $repo docs/examples/admin-tool-requirements.json) (Join-Path $destination examples)
$catalogExamples=Join-Path $destination 'examples/catalog'
$null=New-Item -ItemType Directory $catalogExamples -Force
foreach($name in @('applications.json','applications.non-verified.json','applications.verified-evidence.json')){
 Copy-Item -LiteralPath (Join-Path $repo "docs/examples/catalog/$name") -Destination $catalogExamples
}
Copy-Item -LiteralPath (Join-Path $repo 'docs/examples/catalog-trusted.json') -Destination (Join-Path $destination 'examples')
# Keep the catalog guide, its interface reference and linked Linux receipts together at the archive root.
foreach($name in @('getting-started.md','a1-catalog-search.md','linux-installed-catalog-qualification.md',
 'm4-linux-x64-reproduction.md','m4-linux-x64-qualification.md',
 'administrator-assessment.md','vm-operational-cycle.md','goal4-offline-acceptance.md','goal4-live-canary.md','goal6-operator-runbook.md','a2-catalog-mcp.md','m3-cli-handoff.md','goal1-collector.md','goal1-export.md','goal2-change-reports.md','goal3-admin-workflows.md','goal4-bounded-refresh.md','native-cli.md','native-releases.md','native-architecture.md','native-authentication-validation.md','os-backed-vault.md','profiles-and-cli.md','research-catalog.md','native-passkey-recovery.md','native-research-coverage.md','discovery-source-claims.md','sqlite-flow-evidence.md','sqlite-application-catalog.md','sqlite-scope-history.md','research-cohorts.md','weekly-ci.md','private-maintenance.md')){Copy-Item (Join-Path $repo "docs/$name") (Join-Path $destination $name)}
foreach($name in @('goal4-offline-acceptance.json','goal4-live-canary.json','native-weekly-report-validation-2026-10-13.json','native-maintenance-recovery-validation-2026-10-13.json','passkey-adapter-validation-2026-10-13.json','native-passkey-recovery-validation-2026-10-13.json','native-research-coverage-validation-2026-10-13.json','discovery-source-claims-validation-2026-10-13.json','weekly-catalog-cycle-2026-10-07.json','weekly-catalog-cycle-2026-10-13.json','weekly-ci-validation-2026-10-07.json','weekly-usage-observation-2026-10-13.json','private-maintenance-validation-2026-10-07.json','native-oauth-validation-2026-10-08.json','vault-core-validation-2026-10-08.json','profile-core-validation-2026-10-10.json','native-profile-validation-2026-10-10.json','vault-file-validation-2026-10-10.json','native-forget-key-validation-2026-10-10.json','timestamp-policy-validation-2026-10-11.json','vault-record-validation-2026-10-11.json','native-vault-inspection-validation-2026-10-11.json','native-logout-validation-2026-10-11.json','native-profile-lifecycle-validation-2026-10-11.json','native-scope-planning-validation-2026-10-11.json','native-request-planning-validation-2026-10-11.json','native-fresh-acquisition-validation-2026-10-11.json','browser-service-validation-2026-10-11.json','native-browser-cli-validation-2026-10-11.json','native-maintenance-backup-validation-2026-10-11.json','native-backup-publication-validation-2026-10-11.json','native-token-policy-validation-2026-10-11.json','private-file-publication-validation-2026-10-11.json','native-profile-browser-validation-2026-10-11.json','native-profile-os-validation-2026-10-11.json','native-software-passkey-validation-2026-10-11.json','native-profile-passkey-validation-2026-10-13.json','native-memory-passkey-validation-2026-10-13.json','native-authentication-validation-2026-10-13.json','native-authentication-hosted-validation-2026-10-13.json')){Copy-Item (Join-Path $repo "docs/$name") $destination}
$exe=Join-Path $destination $(if($Runtime.StartsWith('win-')){'tokenforge.exe'}else{'tokenforge'})
[pscustomobject]@{Runtime=$Runtime;Path=$exe;Sha256=(Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant();AuthenticationDependency='Passkey enrollment and implicit authentication adapters: PowerShell 7.6+; explicit Memory software-passkey token acquisition, software-passkey and browser profile login and persisted profile token get/cache/renewal/storage: native; scopes explain, profile create/show/forget-key/inspect-vault, logout, research report/weekly/backup/inspect-backup/restore-backup and token acquire including system-browser PKCE and local software passkey: native';EvidenceDependency='Bundled SQLite'}
