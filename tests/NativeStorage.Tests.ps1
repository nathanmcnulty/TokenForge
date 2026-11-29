BeforeDiscovery {$hasNative=[bool]($env:TOKENFORGE_TEST_NATIVE -and (Test-Path -LiteralPath $env:TOKENFORGE_TEST_NATIVE))}
BeforeAll {
 function Invoke-StorageFixture([string[]]$Arguments,[int]$Expected=0,[switch]$TextOutput){
  $start = [Diagnostics.ProcessStartInfo]::new($env:TOKENFORGE_TEST_NATIVE)
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
  $process = [Diagnostics.Process]::Start($start)
  try {
   $stdout = $process.StandardOutput.ReadToEndAsync()
   $stderr = $process.StandardError.ReadToEndAsync()
   $process.WaitForExit()
   $process.ExitCode | Should -Be $Expected
   if ($Expected -eq 0) {
    $stderr.Result | Should -BeExactly ''
    if ($TextOutput) { return $stdout.Result }
    return $stdout.Result | ConvertFrom-Json
   }
   $stdout.Result | Should -BeExactly ''
   $stderr.Result | Should -Not -Match 'synthetic-private-marker'
   return $stderr.Result | ConvertFrom-Json
  } finally {
   $process.Dispose()
  }
 }
}
Describe 'Storage snapshot help' -Skip:(-not $hasNative) {
 It 'prints snapshot usage for both help forms' {
  $usage = Invoke-StorageFixture @('storage','snapshot','--help') -TextOutput
  $usage | Should -Match 'tokenforge storage snapshot --database SOURCE --output-path DESTINATION'
  $usage | Should -Match '--domain scopes\|flows\|applications'
  (Invoke-StorageFixture @('help','storage','snapshot') -TextOutput) | Should -BeExactly $usage
  (Invoke-StorageFixture @('storage','--help') -TextOutput) | Should -BeExactly $usage
  (Invoke-StorageFixture @('help','storage') -TextOutput) | Should -BeExactly $usage
 }
}
Describe 'Storage snapshot argument diagnostics' -Skip:(-not $hasNative) {
 It 'reports <Case> in the existing error envelope' -ForEach @(
  @{ Case='missing subcommand'; Suffix=@(); Message='Use storage snapshot --database <source> --output-path <destination> --domain <domain> [--json].' }
  @{ Case='unknown subcommand'; Suffix=@('private-command'); Message='Use storage snapshot --database <source> --output-path <destination> --domain <domain> [--json].' }
  @{ Case='unknown flag'; Suffix=@('snapshot','--private-option','private-value'); Message='Use only --database, --output-path, --domain, and --json with storage snapshot.' }
  @{ Case='duplicate valued flag'; Suffix=@('snapshot','--database','private-source','--database','private-other'); Message='Specify --database only once.' }
  @{ Case='duplicate switch'; Suffix=@('snapshot','--json','--json'); Message='Specify --json only once.' }
  @{ Case='missing value'; Suffix=@('snapshot','--output-path'); Message='Provide a value after --output-path.' }
  @{ Case='empty value'; Suffix=@('snapshot','--domain',''); Message='Provide a value after --domain.' }
  @{ Case='flag in value position'; Suffix=@('snapshot','--domain','--private-option'); Message='Provide a value after --domain.' }
  @{ Case='oversized value'; Suffix=@('snapshot','--database',('p' * 4097)); Message='Use a value of at most 4096 characters for --database.' }
  @{ Case='missing database'; Suffix=@('snapshot'); Message='Specify the required --database option.' }
  @{ Case='missing output path'; Suffix=@('snapshot','--database','private-source'); Message='Specify the required --output-path option.' }
  @{ Case='missing domain'; Suffix=@('snapshot','--database','private-source','--output-path','private-destination'); Message='Specify the required --domain option.' }
  @{ Case='invalid domain'; Suffix=@('snapshot','--database','private-source','--output-path','private-destination','--domain','Scopes'); Message='Use scopes, flows, or applications for --domain.' }
 ) {
  $result = Invoke-StorageFixture (@('storage') + $Suffix) 1
  ($result.PSObject.Properties.Name -join ',') | Should -BeExactly 'SchemaVersion,Succeeded,Code,Message'
  $result.SchemaVersion | Should -Be 1
  $result.Succeeded | Should -BeFalse
  $result.Code | Should -BeExactly 'OperationFailed'
  $result.Message | Should -BeExactly $Message
 }
}
Describe 'Linux SQLite snapshot CLI boundaries' -Skip:(-not $hasNative) {
 BeforeEach {
  $root=Join-Path $TestDrive ("synthetic-private-marker-" + [guid]::NewGuid().ToString('N'));$null=[IO.Directory]::CreateDirectory($root,[IO.UnixFileMode]448)
  $database=Join-Path $root scopes.sqlite;$destination=Join-Path $root snapshot.sqlite;$inputPath=Join-Path $root input.json
  [IO.File]::WriteAllText($inputPath,'{"SchemaVersion":1,"Observations":[],"RegistrationAttempts":[]}');[IO.File]::SetUnixFileMode($inputPath,[IO.UnixFileMode]384)
  $null=Invoke-StorageFixture @('evidence','import','--database',$database,'--input',$inputPath)
  $options=@('storage','snapshot','--database',$database,'--output-path',$destination,'--domain','scopes','--json')
 }
 It 'returns a byte-bound private create-new snapshot and refuses overwrite' {
  $result=Invoke-StorageFixture $options
  $result.SchemaVersion|Should -Be 1;$result.Domain|Should -Be scopes;$result.CrossStoreAtomic|Should -BeFalse
  $result.FreshAuthenticationPerformed|Should -BeFalse;$result.Sha256|Should -BeExactly (Get-FileHash $destination -Algorithm SHA256).Hash.ToLowerInvariant()
  ([int][IO.File]::GetUnixFileMode($destination) -band 511)|Should -Be 384
  (Invoke-StorageFixture $options 1).Reason|Should -Be DestinationOccupied
  (Get-FileHash $destination -Algorithm SHA256).Hash.ToLowerInvariant()|Should -BeExactly $result.Sha256
 }
 It 'leaves the source and destination untouched when a trailing argument is invalid' {
  $sourceHash = (Get-FileHash $database -Algorithm SHA256).Hash
  $result = Invoke-StorageFixture ($options + 'private-positional-value') 1
  $result.Message | Should -BeExactly 'Use only --database, --output-path, --domain, and --json with storage snapshot.'
  Test-Path -LiteralPath $destination | Should -BeFalse
  (Get-FileHash $database -Algorithm SHA256).Hash | Should -BeExactly $sourceHash
 }
 It 'refuses mismatched domain and pre-existing sidecars without output' {
  $options[$options.IndexOf('scopes')]='flows'
  $result=Invoke-StorageFixture $options 1
  $result.Code|Should -Be OperationFailed
  $result.Reason|Should -Be UnsupportedSourceStore
  (Get-ChildItem -LiteralPath $root -Filter 'snapshot.sqlite*').Count | Should -Be 0
  $options[$options.IndexOf('flows')]='scopes';[IO.File]::WriteAllText("$destination-journal",'synthetic')
  (Invoke-StorageFixture $options 1).Reason|Should -Be DestinationOccupied
  [IO.File]::ReadAllText("$destination-journal") | Should -BeExactly 'synthetic'
  Test-Path $destination|Should -BeFalse
 }
 It 'reports an occupied destination before validating its file permissions' {
  [IO.File]::WriteAllText($destination,'synthetic-private-marker-contents')
  [IO.File]::SetUnixFileMode($destination,[IO.UnixFileMode]420)
  (Invoke-StorageFixture $options 1).Reason | Should -Be DestinationOccupied
  [IO.File]::ReadAllText($destination) | Should -BeExactly 'synthetic-private-marker-contents'
  ([int][IO.File]::GetUnixFileMode($destination) -band 511) | Should -Be 420
 }
 It 'reports a missing source without creating output' {
  $options[$options.IndexOf($database)] = Join-Path $root missing.sqlite
  (Invoke-StorageFixture $options 1).Reason | Should -Be SourceMissing
  (Get-ChildItem -LiteralPath $root -Filter 'snapshot.sqlite*').Count | Should -Be 0
 }
 It 'refuses non-private or linked source files' {
  [IO.File]::SetUnixFileMode($database,[IO.UnixFileMode]420)
  (Invoke-StorageFixture $options 1).Code|Should -Be OperationFailed
  [IO.File]::SetUnixFileMode($database,[IO.UnixFileMode]384)
  $link=Join-Path $root link.sqlite;$null=New-Item -ItemType SymbolicLink -Path $link -Target $database
  $options[$options.IndexOf($database)]=$link;(Invoke-StorageFixture $options 1).Code|Should -Be OperationFailed
 }
}
