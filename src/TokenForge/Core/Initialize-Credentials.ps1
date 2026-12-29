# Shared bootstrap for module and CI state. Credentials never cross a process boundary.
& {
 $expectedVersion='0.48.0'
 $types=@('TokenForge.Core.StrictAdminAcquisitionResult','TokenForge.Core.RefreshRuntime','TokenForge.Core.AdminWorkflows','TokenForge.Core.ChangeReportFiles','TokenForge.Core.ChangeReports','TokenForge.Core.WeeklyRecipeHash','TokenForge.Core.WeeklyResearchReport','TokenForge.Core.MaintenanceSnapshotCleanupException','TokenForge.Core.MaintenanceSnapshot','TokenForge.Core.MaintenanceSnapshotResult','TokenForge.Core.SoftwarePasskeyFileLease','TokenForge.Core.SoftwarePasskeyRecovery','TokenForge.Core.SoftwarePasskeyRecoveryResult','TokenForge.Core.SoftwarePasskeyRecoveryException','TokenForge.Core.FlowEvidencePolicy','TokenForge.Core.ApplicationCatalogPolicy','TokenForge.Core.ResearchCoverage','TokenForge.Core.DiscoverySourceClaims','TokenForge.Core.PublishedJsonConverter','TokenForge.Core.SoftwarePasskey','TokenForge.Core.SoftwarePasskeySession','TokenForge.Core.CredentialRuntime','TokenForge.Core.ProfileLogin','TokenForge.Core.ProfileLoginResult','TokenForge.Core.MaintenanceBackup','TokenForge.Core.MaintenanceBackupResult','TokenForge.Core.OAuthBrowserAuthorization','TokenForge.Core.BrowserAuthorization','TokenForge.Core.ScopePlanning','TokenForge.Core.ProfileScopeAcquisition','TokenForge.Core.ProfileTokenApi','TokenForge.Core.ProfileTokenLifecycle','TokenForge.Core.ProfileCredentialToken','TokenForge.Core.ProfileStore','TokenForge.Core.VaultInspection',
  'TokenForge.Core.V0250.VaultRecordPolicy','TokenForge.Core.V0240.TimestampPolicy','TokenForge.Core.V0230.ProfileKeyIdentity',
  'TokenForge.Core.V0220.PrivateFiles','TokenForge.Core.V0220.VaultFileTransaction','TokenForge.Core.V0200.ProfilePolicy',
  'TokenForge.Core.V0190.VaultEnvelope','TokenForge.Core.V0100.TokenPolicy','TokenForge.Core.V0110.PlatformVaultKey','TokenForge.Core.V0180.OAuthTransport')
 $dll=Join-Path $PSScriptRoot '../lib/net10.0/TokenForge.Credentials.dll'
 . (Join-Path $PSScriptRoot 'Assert-CredentialAssembly.ps1')
 $dllSha256=$null
 if(Test-Path -LiteralPath $dll){
  try{$identity=[Reflection.AssemblyName]::GetAssemblyName($dll);if($identity.Name -cne 'TokenForge.Credentials' -or $identity.Version.ToString() -cne ($expectedVersion+'.0')){throw 'Identity mismatch.'};$dllSha256=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()}
  catch{throw 'Bundled TokenForge credential runtime is invalid. Reinstall the package; source fallback is disabled for an existing DLL.'}
 }
 $marker='TokenForge.Core.CredentialRuntime' -as [type]
 if($marker -and $dllSha256){Assert-TokenForgeCredentialAssembly -Assembly $marker.Assembly -DllPath $dll -ExpectedSha256 $dllSha256}
 if(-not $marker){
  if(@($types|Where-Object {$_ -as [type]}).Count){throw 'An incompatible TokenForge credential runtime is already loaded. Start a fresh PowerShell process.'}
  if(Test-Path -LiteralPath $dll){
   try{Add-Type -Path $dll -ErrorAction Stop}catch{throw 'Bundled TokenForge credential runtime could not load. Reinstall the package; source fallback is disabled for an existing DLL.'}
  }else{
   $names=Get-Content (Join-Path $PSScriptRoot CredentialSources.json) -Raw|ConvertFrom-Json
   $actual=@(Get-ChildItem $PSScriptRoot -File -Filter '*.cs'|ForEach-Object Name|Sort-Object)
   if(@(Compare-Object $names $actual).Count){throw 'TokenForge credential source list is incomplete.'}
   $paths=@($names|ForEach-Object {Join-Path $PSScriptRoot $_})
   Add-Type -Path $paths -CompilerOptions '/nullable:enable' -ErrorAction Stop
  }
  $marker='TokenForge.Core.CredentialRuntime' -as [type]
 }
 if($marker -and $dllSha256){Assert-TokenForgeCredentialAssembly -Assembly $marker.Assembly -DllPath $dll -ExpectedSha256 $dllSha256}
 # These reviewed DLLs predate the pure JSON helper. Keep every credential
 # type bound to the verified DLL and compile only the converter from source.
 $converter='TokenForge.Core.PublishedJsonConverter'
 if($marker -and !$marker.Assembly.GetType($converter) -and $marker.Assembly.Location){
  $legacyHash=(Get-FileHash -LiteralPath $marker.Assembly.Location -Algorithm SHA256).Hash.ToLowerInvariant()
  if($legacyHash -cin @((Get-TokenForgeHistoricalHealthPairs) | ForEach-Object { $_.Split(':')[1] })){
   Assert-TokenForgeCredentialAssembly -Assembly $marker.Assembly -DllPath $marker.Assembly.Location -ExpectedSha256 $legacyHash
   $projection=Add-Type -Path (Join-Path $PSScriptRoot 'PublishedJsonConverter.cs') -CompilerOptions '/nullable:enable' -PassThru -ErrorAction Stop
   if($projection -ne ($converter -as [type])){throw 'Incompatible catalog converter. Start a fresh PowerShell process.'}
   $types=$types -cne $converter
  }
 }
 if(-not $marker -or $marker::Version -cne $expectedVersion -or @($types|Where-Object {$t=$_ -as [type];-not $t -or $t.Assembly -ne $marker.Assembly}).Count){
  throw 'An incompatible TokenForge credential runtime is already loaded. Start a fresh PowerShell process.'
 }
}
