BeforeAll {
 Import-Module "$PSScriptRoot/../src/TokenForge/TokenForge.psd1" -Force
 $runner="$PSScriptRoot/../scripts/Invoke-TokenForgeDiscoveryRun.ps1"
}
Describe 'Standalone discovery bootstrap boundaries' {
 BeforeEach {
  $state=Join-Path $TestDrive ([guid]::NewGuid().ToString())
  $null=New-Item -ItemType Directory $state
  $inventory=@{TenantFingerprint=('a'*64);PrincipalFingerprint=('b'*64);CapturedAt=[DateTimeOffset]::UtcNow.ToString('o')}
  $inventory|ConvertTo-Json|Set-Content (Join-Path $state inventory.json)
  '{}'|Set-Content (Join-Path $state discovery.json)
  if(-not $IsWindows){[IO.File]::SetUnixFileMode($state,[IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite -bor [IO.UnixFileMode]::UserExecute);foreach($file in @('inventory.json','discovery.json')){[IO.File]::SetUnixFileMode((Join-Path $state $file),[IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite)}}
  $cookie=ConvertTo-SecureString synthetic -AsPlainText -Force
  $claims=[pscustomobject]@{TenantFingerprint=('a'*64);PrincipalFingerprint=('b'*64);ClientId='14d82eec-204b-4c2f-b7e8-296a70dab67e';Audience='00000003-0000-0000-c000-000000000000';Scopes=@('User.Read','Application.Read.All')}
  Mock Import-Module {}
  Mock Get-TokenForgeToken {[pscustomobject]@{AccessToken=(ConvertTo-SecureString synthetic -AsPlainText -Force);TokenClaims=$claims}}
  Mock ConvertFrom-TokenForgeJwtPayload -ModuleName TokenForge {@{oid='synthetic'}}
  Mock Invoke-TokenForgeGraph -ModuleName TokenForge {@{id='synthetic'}}
  Mock Invoke-TokenForgeDiscoveryRun {[pscustomobject]@{Status='Complete';CredentialOutput=$false}}
 }
 AfterEach {$cookie.Dispose()}
 It 'AD-H1 reports a scopes-only restore before bootstrap' {
  & (Get-Module TokenForge) {
   param($root)
   Save-TokenForgeDocument -Path (Join-Path $root discovery-run.json) -Document @{SchemaVersion=1;CohortId=('d'*64)}
   Save-TokenForgeDocument -Path (Join-Path $root scopes.sqlite) -Document @{}
  } $state
  $result=& $runner -StatePath $state -NativeExecutablePath /synthetic/tokenforge -EstsAuth $cookie|ConvertFrom-Json
  $result.Status|Should -Be Failed
  $result.Reason|Should -Be FlowStorageRecoveryRequired
  Should -Invoke Get-TokenForgeToken -Times 0 -Exactly
 }
 It 'requests existing inventory permission and completes with matching cached identity' {
  $r=& $runner -StatePath $state -NativeExecutablePath /synthetic/tokenforge -EstsAuth $cookie|ConvertFrom-Json
  $r.Status|Should -Be Complete
  Should -Invoke Invoke-TokenForgeDiscoveryRun -Times 1 -ParameterFilter {$ExploreAllFlows}
  Should -Invoke Get-TokenForgeToken -Times 1 -ParameterFilter {$Request.Scopes -contains 'Application.Read.All'}
  Should -Invoke Invoke-TokenForgeDiscoveryRun -Times 1
 }
 It 'forwards the pending-client execution cap' {
  $null=& $runner -StatePath $state -NativeExecutablePath /synthetic/tokenforge -EstsAuth $cookie -MaxPendingClients 25
  Should -Invoke Invoke-TokenForgeDiscoveryRun -Times 1 -Exactly -ParameterFilter {$MaxPendingClients -eq 25}
 }
 It 'forwards bounded retry options' {
  $null=& $runner -StatePath $state -NativeExecutablePath /synthetic/tokenforge -EstsAuth $cookie -MaxTransientRetries 2 -RetryDelaySeconds 7
  Should -Invoke Invoke-TokenForgeDiscoveryRun -Times 1 -ParameterFilter {$MaxTransientRetries -eq 2 -and $RetryDelaySeconds -eq 7}
 }
 It 'reports exhausted typed retries without exposing exception details' {
  Mock Invoke-TokenForgeDiscoveryRun {throw [Management.Automation.ErrorRecord]::new([InvalidOperationException]::new('synthetic private detail'),'TokenForge.TransientIdentity',[Management.Automation.ErrorCategory]::ResourceUnavailable,$null)}
  $r=& $runner -StatePath $state -NativeExecutablePath /synthetic/tokenforge -EstsAuth $cookie|ConvertFrom-Json
  $r.Status|Should -Be TransientExhausted
  $r.Reason|Should -Be TransientExhausted
  ($r|ConvertTo-Json -Compress)|Should -Not -Match 'synthetic private detail'
 }
 It 'does not classify an untyped failure as retryable' {
  Mock Invoke-TokenForgeDiscoveryRun {throw 'TokenForge.TransientIdentity'}
  $r=& $runner -StatePath $state -NativeExecutablePath /synthetic/tokenforge -EstsAuth $cookie|ConvertFrom-Json
  $r.Status|Should -Be Failed
  $r.Stage|Should -Be Discovery
 }
 It 'keeps JSON output clean and emits only fixed orchestration stages with Verbose' {
  Mock Get-TokenForgeToken {
   Write-Warning 'synthetic token warning'
   Write-Verbose 'synthetic provider details'
   [pscustomobject]@{AccessToken=(ConvertTo-SecureString synthetic -AsPlainText -Force);TokenClaims=$claims}
  }
  $output=@(& $runner -StatePath $state -NativeExecutablePath /synthetic/tokenforge -EstsAuth $cookie -Verbose 3>&1 4>&1)
  $messages=@($output|Where-Object {$_ -is [Management.Automation.VerboseRecord]}|ForEach-Object Message)
  $messages|Should -Be @('Discovery stage: Configuration','Discovery stage: Authentication','Discovery stage: Authorization','Discovery stage: Identity','Discovery stage: PublicSources','Discovery stage: Inventory','Discovery stage: Discovery','Discovery stage: Finished')
  @($output|Where-Object {$_ -is [Management.Automation.WarningRecord]}).Count|Should -Be 0
  $json=@($output|Where-Object {$_ -is [string]})
  $json.Count|Should -Be 1
  ($json[0]|ConvertFrom-Json).Status|Should -Be Complete
 }
 It 'stops before inventory or discovery when issued permissions are insufficient' {
  $claims.Scopes=@('User.Read')
  $r=& $runner -StatePath $state -NativeExecutablePath /synthetic/tokenforge -EstsAuth $cookie|ConvertFrom-Json
  $r.Status|Should -Be RequestBlocked
  $r.Reason|Should -Be RequestBlocked
  Should -Invoke Invoke-TokenForgeDiscoveryRun -Times 0
 }
 It 'rejects a cached workspace belonging to another principal' {
  $claims.PrincipalFingerprint='e'*64
  $r=& $runner -StatePath $state -NativeExecutablePath /synthetic/tokenforge -EstsAuth $cookie|ConvertFrom-Json
  $r.Status|Should -Be AccountMismatch
  $r.Reason|Should -Be AccountMismatch
  Should -Invoke Invoke-TokenForgeDiscoveryRun -Times 0
 }
 It 'refuses concurrent orchestration before authentication and releases its own locks' {
  $path=Join-Path $state '.discovery.lock'
  $lock=[TokenForge.Core.V0220.PrivateFiles]::Open($path,$true)
  try{
   $r=& $runner -StatePath $state -NativeExecutablePath /synthetic/tokenforge -EstsAuth $cookie|ConvertFrom-Json
   $r.Status|Should -Be Failed
   Should -Invoke Get-TokenForgeToken -Times 0
  }finally{$lock.Dispose()}
  $r=& $runner -StatePath $state -NativeExecutablePath /synthetic/tokenforge -EstsAuth $cookie|ConvertFrom-Json
  $r.Status|Should -Be Complete
 }
}
