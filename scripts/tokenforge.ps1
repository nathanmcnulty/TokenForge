#Requires -Version 7.6
[CmdletBinding()]
param(
 [Parameter(Position=0,Mandatory)][ValidateSet('profile','login','logout','status','doctor','token','scopes','graph','research','health')][string]$Command,
 [Parameter(Position=1)][ValidateSet('create','forget-key','show','get','explain','permissions','connect','disconnect','report','export-flows','backup','weekly','collect','sync','status','lookup','contribution')][string]$Operation,
 [ValidatePattern('^[a-z][a-z0-9_-]{0,63}$')][string]$Profile='default',
 [string]$SnapshotPath,[string]$BackupDirectory,[string]$Root,[string]$Tenant,[string]$StatePath,[string]$ExportPath,[string]$FlowPath,[string]$MetadataPath,[string]$NativeExecutablePath,[switch]$SummaryOnly,
 [ValidatePattern('^[a-f0-9]{64}$')][string]$TenantFingerprint,[ValidatePattern('^[a-f0-9]{64}$')][string]$PrincipalFingerprint,
 [ValidateSet('Memory','Passphrase','OperatingSystem')][string]$Storage='Memory',
 [ValidateSet('graph','arm')][string]$Resource='graph',[string[]]$Scope,
 [securestring]$VaultPassword,[securestring]$EstsAuth,
 [string]$ExchangePath,[switch]$ReplayCatalog,[string]$OutputPath,[string]$FixturePath,[string]$PreviousExchangePath,[string]$SourceRevision,[string]$ContributionPath,
 [string]$Repository,[string]$RepositoryId,[string]$WorkflowId,[string]$RunId,[string]$SourceBranch,[securestring]$GitHubToken,
 [ValidateLength(1,256)][string]$Name,[guid]$AppId=[guid]::Empty,[ValidateRange(1,100)][int]$Limit=20,
 [ValidateRange(0.01,600)][double]$MaxSeconds=600,
 [string]$PasskeyPath,[string]$XdrModulePath,[ValidateLength(0,320)][string]$LoginHint,[switch]$Browser,[switch]$Interactive,
 [guid]$BootstrapClientId='038ddad9-5bbe-4f64-b0cd-12434d1e633b',
 [ValidateRange(0,8760)][int]$MaxAdditionalScopes=0,[ValidateRange(0,8760)][int]$MaxBootstrapAdditionalScopes=0,
 [uri]$ApiUri,[string]$GraphCommand,[switch]$PromptPassphrase,[switch]$Json
)
$ErrorActionPreference='Stop'
$manifest=Join-Path $PSScriptRoot '../src/TokenForge/TokenForge.psd1'
if($ReplayCatalog -and ($Command -ne 'health' -or $Operation -ne 'sync' -or $Repository)){throw '-ReplayCatalog requires health sync with a local exchange.'}
if($Command -eq 'health'){
 if(@($PSBoundParameters.Keys|Where-Object {$_ -in @('Profile','Root','Tenant','VaultPassword','EstsAuth','PasskeyPath','XdrModulePath','LoginHint','Browser','Interactive','PromptPassphrase','Scope','ApiUri','GraphCommand')}).Count){throw 'Public health does not accept account authentication options.'}
 if(-not $NativeExecutablePath){$NativeExecutablePath=Join-Path $PSScriptRoot '../tokenforge'}
 $options=@{NativeExecutablePath=$NativeExecutablePath}
 switch($Operation){
  collect {
   $options.OutputPath=$OutputPath;$options.SourceRevision=$SourceRevision;$options.MaxSeconds=$MaxSeconds
   if($FixturePath){$options.FixturePath=$FixturePath};if($PreviousExchangePath){$options.PreviousExchangePath=$PreviousExchangePath}
   $healthResult=& (Join-Path $PSScriptRoot 'Invoke-TokenForgePublicHealth.ps1') @options|ConvertFrom-Json
  }
  sync {
   $options.StatePath=$StatePath
   if($Repository){foreach($key in @('Repository','RepositoryId','WorkflowId','RunId','SourceRevision','SourceBranch')){$options[$key]=$PSBoundParameters[$key]};if($GitHubToken){$options.GitHubToken=$GitHubToken}}
   else{$options.ExchangePath=$ExchangePath;$options.ReplayCatalog=$ReplayCatalog}
   $healthResult=& (Join-Path $PSScriptRoot 'Sync-TokenForgePublicHealth.ps1') @options
  }
  status {$options.StatePath=$StatePath;$options.Status=$true;$healthResult=& (Join-Path $PSScriptRoot 'Sync-TokenForgePublicHealth.ps1') @options}
  lookup {
   . (Join-Path $PSScriptRoot 'TokenForgePublicHealth.ps1')
   . (Join-Path $PSScriptRoot 'TokenForgePublicHealthSync.ps1')
   $options.StatePath=$StatePath;$options.AppId=$AppId;$options.Limit=$Limit;if($Name){$options.Name=$Name}
   $healthResult=Find-TokenForgePublicHealthApplication @options
  }
  contribution {$options.InputPath=$ContributionPath;if($ExchangePath){$options.ExchangePath=$ExchangePath};$healthResult=& (Join-Path $PSScriptRoot 'Test-TokenForgePublicContribution.ps1') @options|ConvertFrom-Json}
  default {throw 'Use health collect, sync, status, lookup or contribution.'}
 }
 if($Json){$healthResult|ConvertTo-Json -Depth 100}else{$healthResult}
 return
}
if(-not (Get-Module TokenForge)){Import-Module $manifest}
$common=@{Name=$Profile;Root=$Root}
try{
 if($Command -eq 'research' -and $Operation -in @('backup','weekly') -and @($PSBoundParameters.Keys|Where-Object {$_ -in @('PromptPassphrase','VaultPassword','EstsAuth','PasskeyPath','XdrModulePath','Browser','Interactive','LoginHint')}).Count){throw 'Offline maintenance commands do not accept authentication options.'}
 if($PromptPassphrase){
  if($VaultPassword){throw 'Choose a provided passphrase or an interactive prompt.'}
  $VaultPassword=Read-Host 'Vault passphrase' -AsSecureString
 }
 if($Scope -and $Scope.Count -eq 1 -and $Scope[0].Contains(',')){$Scope=@($Scope[0].Split(','))}
 $result=switch($Command){
  profile {
   switch($Operation){
    create {if(-not $Tenant){throw 'Tenant is required.'};New-TokenForgeProfile @common -Tenant $Tenant -StatePath $StatePath -Storage $Storage -BootstrapClientId $BootstrapClientId -MaxAdditionalScopes $MaxAdditionalScopes -MaxBootstrapAdditionalScopes $MaxBootstrapAdditionalScopes -PasskeyPath $PasskeyPath -XdrModulePath $XdrModulePath}
    forget-key {Remove-TokenForgeProfileKey @common}
    show {Get-TokenForgeProfile @common}
    default {throw 'Use profile create or profile show.'}
   }
  }
  login {Connect-TokenForgeProfile @common -VaultPassword $VaultPassword -EstsAuth $EstsAuth -Browser:$Browser -Interactive:$Interactive -LoginHint $LoginHint}
  logout {Disconnect-TokenForgeProfile @common -VaultPassword $VaultPassword}
  status {Get-TokenForgeProfileStatus @common -VaultPassword $VaultPassword}
  doctor {Test-TokenForgeProfile @common -VaultPassword $VaultPassword}
  token {
   if($Operation -ne 'get' -or -not $Scope){throw 'Use token get -Scope with explicit API scopes.'}
   $token=Get-TokenForgeProfileToken @common -VaultPassword $VaultPassword -Resource $Resource -Scope $Scope -ApiUri $ApiUri -LoginHint $LoginHint
   try{[pscustomobject]@{SchemaVersion=1;Profile=$Profile;ClientId=$token.Request.ClientId;ResourceId=$token.Request.ResourceId;RequestedScopes=@($token.Request.Scopes);IssuedScopes=@($token.TokenClaims.Scopes);ExpiresAt=$token.ExpiresAt;Evidence=$token.Evidence;ApiCheck=$token.ApiCheck;CredentialOutput=$false}}
   finally{$token.AccessToken.Dispose();if($token.RefreshToken){$token.RefreshToken.Dispose()}}
  }
  scopes {
   if($Operation -ne 'explain' -or -not $Scope){throw 'Use scopes explain -Scope with explicit API scopes.'}
   $p=Get-TokenForgeProfile @common
   if(-not $p.ExpectedPrincipalFingerprint){throw 'Log in before selecting account-specific evidence.'}
   $id=if($Resource -eq 'graph'){'00000003-0000-0000-c000-000000000000'}else{'797f4846-ba00-4fd7-ba43-dac1f8f63013'}
   Get-TokenForgeScopeCandidates -Inventory (Get-Content (Join-Path $p.StatePath inventory.json) -Raw|ConvertFrom-Json) -Database (Get-TokenForgeScopeDatabase (Join-Path $p.StatePath $(if(Test-Path (Join-Path $p.StatePath scopes.sqlite)){'scopes.sqlite'}else{'scopes.json'})) -Latest) -ResourceId $id -Scope $Scope -PrincipalFingerprint $p.ExpectedPrincipalFingerprint -MaxAgeHours $p.MaxAgeHours
  }
  research {
   if($Operation -eq 'weekly'){
    if(-not $StatePath -or -not (Test-Path -LiteralPath $StatePath -PathType Container)){throw 'Choose a public discovery-data directory with StatePath.'}
    if((Get-Item -LiteralPath $StatePath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked weekly data is not allowed.'}
    . (Join-Path $PSScriptRoot 'TokenForgeCiState.ps1')
    $now=[DateTimeOffset]::UtcNow
    $week=Get-TfCiWeek $now
    $reports=@(foreach($mode in @('Shallow','Deep')){
     $path=Join-Path $StatePath ('weekly-'+$mode.ToLowerInvariant()+'.json')
     if(-not (Test-Path -LiteralPath $path)){continue}
     $file=Get-Item -LiteralPath $path -Force
     if(($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 134217728){throw 'Invalid frozen recipe file.'}
     [TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson([TokenForge.Core.WeeklyResearchReport]::Create((Get-Content -LiteralPath $path -Raw),$mode,$now))
    })
    if(-not $reports.Count){throw 'No frozen weekly recipes were found.'}
    [pscustomobject]@{SchemaVersion=1;CurrentWeek=$week;Reports=$reports;Evidence='OfflineFrozenRecipesNotUniversalSupportOrApiAuthorization';CredentialOutput=$false}
    break
   }
   if($Operation -eq 'backup'){
    if(-not $SnapshotPath -or -not $BackupDirectory){throw 'Choose SnapshotPath and BackupDirectory.'}
    & (Join-Path $PSScriptRoot 'Export-TokenForgeMaintenanceBackup.ps1') -SnapshotPath $SnapshotPath -BackupDirectory $BackupDirectory
    break
   }
   $p=if($StatePath){$null}else{Get-TokenForgeProfile @common}
   $state=if($StatePath){$StatePath}else{$p.StatePath}
   if(-not $FlowPath){$candidate=Join-Path $state $(if(Test-Path (Join-Path $state 'flows.sqlite')){'flows.sqlite'}else{'flows.json'});if(Test-Path -LiteralPath $candidate -PathType Leaf){$FlowPath=$candidate}}
   switch($Operation){
    report {
     $metadata=if($MetadataPath){$MetadataPath}elseif(Test-Path (Join-Path $state applications.sqlite)){Join-Path $state applications.sqlite}else{Join-Path $state applications.json}
     $options=@{MetadataPath=$metadata;FlowPath=$FlowPath;NativeExecutablePath=$NativeExecutablePath;SummaryOnly=$SummaryOnly}
     if($TenantFingerprint -or $PrincipalFingerprint){$options.TenantFingerprint=$TenantFingerprint;$options.PrincipalFingerprint=$PrincipalFingerprint}
     elseif($p -and $p.ExpectedPrincipalFingerprint){$options.TenantFingerprint=$p.ExpectedTenantFingerprint;$options.PrincipalFingerprint=$p.ExpectedPrincipalFingerprint}
     Get-TokenForgeResearchCoverage @options
    }
    export-flows {if(-not $FlowPath){$FlowPath=Join-Path $state flows.json};if(-not $ExportPath){throw 'Choose ExportPath.'};$selection=@{};if($TenantFingerprint){$selection.TenantFingerprint=$TenantFingerprint};if($PrincipalFingerprint){$selection.PrincipalFingerprint=$PrincipalFingerprint};Export-TokenForgeFlowEvidence $FlowPath -OutputPath $ExportPath -NativeExecutablePath $NativeExecutablePath @selection;[pscustomobject]@{SchemaVersion=1;Exported=$true;CredentialOutput=$false}}
    default {throw 'Use research report, research weekly, research export-flows, or research backup.'}
   }
  }
  graph {
   switch($Operation){
    permissions {Find-TokenForgeGraphPermission -Command $GraphCommand}
    connect {Connect-TokenForgeGraph @common -VaultPassword $VaultPassword -Scope $Scope}
    disconnect {Disconnect-TokenForgeGraph}
    default {throw 'Use graph permissions, graph connect, or graph disconnect in a dedicated PowerShell process.'}
   }
  }
 }
 if($Json){ConvertTo-Json -InputObject $result -Depth 15}
 elseif($Command -eq 'research' -and $Operation -eq 'weekly'){
  foreach($report in $result.Reports){
   "$($report.Mode) [$($report.Week)]: $($report.AssessedApplications)/$($report.SelectedApplications) applications assessed; $($report.AssessedPairs)/$($report.SelectedPairs) resource pairs assessed; $($report.SuccessfulApplications) apps / $($report.SuccessfulPairs) pairs succeeded."
   "Remaining: $($report.RemainingApplications) applications / $($report.RemainingPairs) pairs; pending batches $($report.PendingBatches), exhausted $($report.ExhaustedBatches). $($report.NextAction)"
  }
  'Assessment includes structural exclusions. Successful token observations do not establish universal support or API authorization.'
 }else{$result}
 $global:LASTEXITCODE=0
 if($Command -eq 'profile' -and $Operation -eq 'forget-key' -and $result -and -not $result.KeyRemoved){
  $global:LASTEXITCODE=1
  if($MyInvocation.InvocationName -ne '.'){exit 1}
 }
}catch{
 # Do not echo dependency exception messages or invocation lines that may contain credentials.
 if($Json){[pscustomobject]@{SchemaVersion=1;Succeeded=$false;Code='OperationFailed';Message='Operation failed. Use the module API for bounded diagnostic errors.'}|ConvertTo-Json -Compress}else{Write-Warning 'Operation failed. Use the module API for bounded diagnostic errors.'}
 $global:LASTEXITCODE=1
 if($MyInvocation.InvocationName -ne '.'){exit 1}
}finally{if($PromptPassphrase -and $VaultPassword){$VaultPassword.Dispose()}}
