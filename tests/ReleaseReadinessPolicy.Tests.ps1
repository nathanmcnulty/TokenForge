Describe 'Offline release readiness policy' {
 It 'restores portable locks before selecting a runtime and respects NoRestore' {
  $builder="$PSScriptRoot/../scripts/Build-TokenForgeNative.ps1"
  $stub=Join-Path $TestDrive 'dotnet.ps1'
  $calls=Join-Path $TestDrive 'calls.txt'
  @'
$args -join ' ' | Add-Content (Join-Path $PSScriptRoot 'calls.txt')
if($args[0] -eq 'restore' -and !(Test-Path (Join-Path $PSScriptRoot 'fail'))){exit 0}
exit 1
'@ | Set-Content $stub
  $options=@{Runtime='linux-x64';Dotnet=$stub;OutputPath=$TestDrive;DevelopmentBuild=$true}
  { & $builder @options } | Should -Throw '*Native publish failed*'
  $lines=@(Get-Content $calls)
  $lines.Count | Should -Be 2
  $lines[0] | Should -Match '^restore .+TokenForge\.Cli\.csproj --locked-mode$'
  $lines[1] | Should -Match '^publish .+--runtime linux-x64 .*--no-restore'
  Clear-Content $calls
  { & $builder @options -NoRestore } | Should -Throw '*Native publish failed*'
  @(Get-Content $calls) | Should -Be @($lines[1])
  Clear-Content $calls
  $null=New-Item (Join-Path $TestDrive 'fail') -ItemType File
  { & $builder @options } | Should -Throw '*Native restore failed*'
  @(Get-Content $calls) | Should -Be @($lines[0])
 }
 It 'keeps validation manual and checks the existing opt-in schedule separately' {
  foreach($file in Get-ChildItem "$PSScriptRoot/../.github/workflows" -Filter '*.yml'){
   $text=Get-Content $file.FullName -Raw
   if($file.Name -ceq 'tokenforge-sealer.yml'){
    $pin=[regex]::Match($text,'(?m)^  TF_SEALER_CODE_COMMIT: ([a-f0-9]{40})$')
    $pin.Success|Should -BeTrue
    $template=Get-Content "$PSScriptRoot/../publication/tokenforge-sealer.template.yml" -Raw
    $text|Should -BeExactly ($template.Replace('@TOKENFORGE_CODE_COMMIT@',$pin.Groups[1].Value).Replace('@TOKENFORGE_SEAL_GUARD@','${{ false }}'))
   }elseif($file.Name -ceq 'signin-review-candidates.yml'){
    $text|Should -Match '(?m)^"on":\r?\n  schedule:\r?\n    - cron: "37 16 \* \* \*"\r?\n  workflow_dispatch:'
    $text|Should -Match "github.event_name == 'schedule' && vars.TOKENFORGE_SIGNIN_SCHEDULE_ENABLED == 'true'"

   }else{
    $text|Should -Match '(?m)^(?:on|"on"):\r?\n  workflow_dispatch:'
    $text|Should -Not -Match '(?m)^  workflow_call:'
   }
   $triggers=($text -split '(?m)^permissions:|^jobs:',2)[0]
   $triggers|Should -Not -Match '(?m)^  (push|pull_request|workflow_run):'
   $schedules=[regex]::Matches($triggers,'(?m)^  schedule:').Count
   $schedules|Should -Be ([int]($file.Name -ceq 'signin-review-candidates.yml'))
  }
  $discovery=Get-Content "$PSScriptRoot/../.github/workflows/discovery.yml" -Raw
  $discovery|Should -Match '(?s)\n  push:\n    needs:.*?\n    if: \$\{\{ false \}\}'
 }
 It 'stages the supported operator files and excludes worker scripts for <Package>' -ForEach @(
  @{Package='Native';Docs=''}
  @{Package='Module';Docs='docs/'}
 ) {
  $repo=Split-Path $PSScriptRoot -Parent
  . "$repo/scripts/Copy-TokenForgePackageSource.ps1"
  $stage=Join-Path $TestDrive $Package
  Copy-TokenForgePackageFiles -Package $Package -SourceRoot $repo -DestinationRoot $stage
  foreach($name in @('Get-TokenForgeCollectorStatus.ps1','Invoke-TokenForgeDiscoveryRun.ps1','Invoke-TokenForgeInventory.ps1','TokenForgeDiscoveryCandidate.ps1','Test-TokenForgeOfflinePackage.ps1')){
   Test-Path -LiteralPath "$stage/scripts/$name" -PathType Leaf | Should -BeTrue
  }
  foreach($name in @('goal1-collector.md','goal1-export.md','goal2-change-reports.md','goal4-bounded-refresh.md','goal6-operator-runbook.md','native-profile-validation-2026-10-10.json')){
   (Get-FileHash -LiteralPath "$stage/$Docs$name").Hash | Should -BeExactly (Get-FileHash -LiteralPath "$repo/docs/$name").Hash
  }
  Test-Path "$stage/scripts/Invoke-TokenForgeLiveComparison.ps1" | Should -Be ($Package -eq 'Module')
  Test-Path "$stage/examples/catalog/applications.json" | Should -Be ($Package -eq 'Native')
  Test-Path "$stage/scripts/Invoke-TokenForgeCiDiscovery.ps1" | Should -BeFalse
  Test-Path "$stage/scripts/Invoke-TokenForgeSealer.ps1" | Should -BeFalse
  Test-Path "$stage/docs/archive/receipts" | Should -BeFalse
  $readme=if($Package -eq 'Native'){'docs/native-cli.md'}else{'README.md'}
  (Get-FileHash "$stage/README.md").Hash | Should -BeExactly (Get-FileHash "$repo/$readme").Hash
 }
}
