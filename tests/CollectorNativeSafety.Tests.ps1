BeforeAll {Import-Module "$PSScriptRoot/../src/TokenForge/TokenForge.psd1" -Force}
Describe 'Original-target SQLite collector recovery' -Skip:([string]::IsNullOrEmpty($env:TOKENFORGE_TEST_NATIVE)) {
 BeforeEach {
  $root=Join-Path $TestDrive ([guid]::NewGuid().ToString());$null=New-Item -ItemType Directory $root
  if(-not $IsWindows){[IO.File]::SetUnixFileMode($root,[IO.UnixFileMode]448)}
  $path=Join-Path $root scopes.sqlite;$flow=Join-Path $root flows.sqlite
  $secret=ConvertTo-SecureString synthetic -AsPlainText -Force
  $client='11111111-1111-1111-1111-111111111111';$graph='00000003-0000-0000-c000-000000000000'
  $inventory=[pscustomobject]@{TenantFingerprint=('a'*64);PrincipalFingerprint=('b'*64);DiscoveryCatalogHash=('c'*64);Applications=@([pscustomobject]@{AppId=$client;Registration='Present';Ownership='VerifiedMicrosoftOwner';AccountEnabled=$true;RedirectUris=@('https://login.microsoftonline.com/common/oauth2/nativeclient');PreferredRedirectUri='https://login.microsoftonline.com/common/oauth2/nativeclient';IdentifierUris=@()})}
  $budget=& (Get-Module TokenForge) {New-TokenForgeOperationBudget}
  $opts=@{Inventory=$inventory;EstsAuth=$secret;ResourceId=$graph;DatabasePath=$path;FlowDatabasePath=$flow;Protocols=@('OAuth2V2Pkce');DelayMilliseconds=0;StopOnTransientFailure=$true;OperationBudget=$budget;NativeExecutablePath=$env:TOKENFORGE_TEST_NATIVE;CohortFingerprint=('d'*64)}
  Mock Get-TokenForgeToken -ModuleName TokenForge {param($Request) [pscustomobject]@{AccessToken=ConvertTo-SecureString synthetic -AsPlainText -Force;RefreshToken=$null;GrantedScopes=@('User.Read');TokenClaims=[pscustomobject]@{Readable=$true;HasDelegatedScopeClaim=$true;Scopes=@('User.Read');TenantFingerprint=('a'*64);PrincipalFingerprint=('b'*64);ClientId=$Request.ClientId;Audience=$Request.ResourceId}}}
 }
 AfterEach {$secret.Dispose()}
 It 'AD-H2 validates both stores on resume and status without exporting full history' {
  $recipe=@{Format='TokenForgeResearchCohort';SchemaVersion=1;CreatedAt=[DateTimeOffset]::UtcNow.ToString('o');TenantFingerprint=('a'*64);PrincipalFingerprint=('b'*64);InventoryHash=('e'*64);CatalogHash=('c'*64);Authority='organizations';Protocols=$opts.Protocols;MaxRedirects=1;ExploreAllFlows=$true;Pairs=@(@{ClientId=$client;ResourceId=$graph})}
  $created=& (Get-Module TokenForge) {param($path,$recipe) Invoke-TokenForgeNativeEvidence $path cohort -Domain evidence -Document $recipe -BatchSize 1 -NativeExecutablePath $env:TOKENFORGE_TEST_NATIVE} $path $recipe
  $opts.CohortFingerprint=$created.PlanId
  & (Get-Module TokenForge) {param($binding) Save-TokenForgeDocument -Path $binding -Document 'New'} "$path.$($created.PlanId).flow-state"
  $null=Invoke-TokenForgeScopeProbe @opts
  $script:runNative=& (Get-Module TokenForge) {(Get-Item Function:Invoke-TokenForgeNativeJsonProcess).ScriptBlock}
  Mock Invoke-TokenForgeNativeJsonProcess -ModuleName TokenForge {
   param($StartInfo,$Operation,$TimeoutHint,$MaximumStdoutBytes)
   if($StartInfo.ArgumentList[1] -eq 'export' -and '--plan' -notin $StartInfo.ArgumentList -and '--flow-plan' -notin $StartInfo.ArgumentList){throw 'Unexpected history export'}
   if(!$MaximumStdoutBytes){$MaximumStdoutBytes=128MB}
   & $script:runNative $StartInfo $Operation $TimeoutHint $MaximumStdoutBytes
  }
  @(Invoke-TokenForgeScopeProbe @opts).Count|Should -Be 0
  $result=Get-TokenForgeCollectorStatus $path $created.PlanId $flow -NativeExecutablePath $env:TOKENFORGE_TEST_NATIVE
  $result.Status|Should -Be Complete
  $result.Pairs.Complete|Should -Be 1
  $result.Cells.Complete|Should -Be 1
  Should -Invoke Invoke-TokenForgeNativeJsonProcess -ModuleName TokenForge -Times 2 -Exactly -ParameterFilter { $StartInfo.ArgumentList[0] -eq 'flows' -and $StartInfo.ArgumentList[1] -eq 'validate' -and $StartInfo.ArgumentList[2] -eq '--database' }
  Should -Invoke Invoke-TokenForgeNativeJsonProcess -ModuleName TokenForge -Times 2 -Exactly -ParameterFilter { $StartInfo.ArgumentList[0] -eq 'evidence' -and $StartInfo.ArgumentList[1] -eq 'validate' -and $StartInfo.ArgumentList[2] -eq '--database' }
  Should -Invoke Get-TokenForgeToken -ModuleName TokenForge -Times 1 -Exactly
 }
 It 'AD-H1 refuses to replay when initialized SQLite flow storage disappears before projection (<Restore>)' -ForEach @(
  @{Restore='MissingFlows'},@{Restore='ScopesOnly'}
 ) {
  {Invoke-TokenForgeScopeProbe @opts -CheckpointAction {throw 'synthetic interruption'}}|Should -Throw '*interruption*'
  if($Restore -eq 'ScopesOnly'){
   $restored=Join-Path $root restored
   $null=[IO.Directory]::CreateDirectory($restored,[IO.UnixFileMode]448)
   $opts.DatabasePath=Join-Path $restored scopes.sqlite
   $flow=$opts.FlowDatabasePath=Join-Path $restored flows.sqlite
   [IO.File]::Copy($path,$opts.DatabasePath)
  }else{[IO.File]::Move($flow,"$flow.saved")}
  {Invoke-TokenForgeScopeProbe @opts -RecoverUnknown}|Should -Throw '*flow storage*recovery required*'
  Test-Path $flow|Should -BeFalse
  Should -Invoke Get-TokenForgeToken -ModuleName TokenForge -Times 0 -Exactly
 }
 It 'counts every persisted uncertainty and refuses a second recovery after restart' {
  {Invoke-TokenForgeScopeProbe @opts -CheckpointAction {throw 'synthetic interruption'}}|Should -Throw
  {Invoke-TokenForgeScopeProbe @opts -RecoverUnknown -CheckpointAction {throw 'synthetic interruption'}}|Should -Throw
  (Get-TokenForgeFlowEvidence $flow -NativeExecutablePath $env:TOKENFORGE_TEST_NATIVE).Attempts.Count|Should -Be 2
  {Invoke-TokenForgeScopeProbe @opts -RecoverUnknown}|Should -Throw '*unknown*'
  Should -Invoke Get-TokenForgeToken -ModuleName TokenForge -Times 0 -Exactly
 }
 It 'repairs primary evidence without issuance and preserves its original observation date' {
  $script:checks=0
  {Invoke-TokenForgeScopeProbe @opts -CheckpointAction {$script:checks++;if($script:checks -eq 2){throw 'synthetic projection interruption'}}}|Should -Throw
  $before=Get-TokenForgeFlowEvidence $flow -NativeExecutablePath $env:TOKENFORGE_TEST_NATIVE
  $result=Invoke-TokenForgeScopeProbe @opts
  $result.ObservedAt|Should -Be $before.Attempts[0].ObservedAt
  $after=Get-TokenForgeFlowEvidence $flow -NativeExecutablePath $env:TOKENFORGE_TEST_NATIVE
  $after.Attempts.Count|Should -Be 1
  Should -Invoke Get-TokenForgeToken -ModuleName TokenForge -Times 1 -Exactly
 }
 It 'refuses corrupted older history before issuing a request' {
  $null=Invoke-TokenForgeScopeProbe @opts
  $program='import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute("UPDATE flow_attempts SET payload=?", ("{\"AccessToken\":\"synthetic\"}",)); c.commit(); c.close()'
  & python3 -c $program $flow
  $LASTEXITCODE|Should -Be 0
  {Invoke-TokenForgeScopeProbe @opts}|Should -Throw '*cannot be read*'
  Should -Invoke Get-TokenForgeToken -ModuleName TokenForge -Times 1 -Exactly
 }
}
