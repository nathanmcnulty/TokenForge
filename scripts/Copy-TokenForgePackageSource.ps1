#Requires -Version 7.6
# Build input is a Git checkout. Copy tracked source files, never local state.
function Copy-TokenForgePackageSource {
 [CmdletBinding()]
 param([Parameter(Mandatory)][string]$SourceRoot,[Parameter(Mandatory)][string]$DestinationRoot,
  [Parameter(Mandatory)][ValidateSet('src/TokenForge','manifests','docs')][string]$Prefix)
 $ErrorActionPreference='Stop'
 $source=Resolve-TokenForgePackagePath $SourceRoot
 $destination=Resolve-TokenForgePackagePath $DestinationRoot
 $start=[Diagnostics.ProcessStartInfo]::new('git')
 $start.StandardOutputEncoding=[Text.UTF8Encoding]::new($false,$true)
 $start.UseShellExecute=$false;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
 foreach($argument in @('-C',$source,'ls-files','--cached','-z','--',"$Prefix/")){$start.ArgumentList.Add($argument)}
 $process=[Diagnostics.Process]::Start($start)
 try{
  $stdout=$process.StandardOutput.ReadToEndAsync();$stderr=$process.StandardError.ReadToEndAsync()
  if(-not $process.WaitForExit(30000)){$process.Kill($true);throw 'Package source discovery timed out.'}
  if($process.ExitCode){throw 'Package source requires a readable Git checkout.'}
  try{$tracked=$stdout.GetAwaiter().GetResult()}catch{throw 'Package source listing must use valid UTF-8.'}
  if($tracked.Length -gt 4194304){throw 'Package source listing exceeded its bound.'}
 }finally{$process.Dispose()}
 $paths=@($tracked.Split([char]0,[StringSplitOptions]::RemoveEmptyEntries))
 if(-not $paths.Count){throw 'Required package source files are missing.'}
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($relative in $paths){
  if(-not $relative.StartsWith("$Prefix/",[StringComparison]::Ordinal) -or $relative -match '[\\\x00-\x1f\x7f]' -or @($relative.Split('/') | Where-Object {$_ -in @('','.', '..')}).Count -gt 0 -or -not $seen.Add($relative)){throw 'Invalid package source path.'}
  if($Prefix -eq 'docs' -and -not $relative.EndsWith('.md',[StringComparison]::Ordinal)){continue}
  $sourceFile=Join-Path $source $relative
  for($part=$sourceFile;$part;$part=[IO.Path]::GetDirectoryName($part)){
   $item=Get-Item -LiteralPath $part -Force
   if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Package source paths must not contain links.'}
   if($part -eq $source){break}
  }
  if(-not [IO.File]::Exists($sourceFile)){throw 'Required package source must be a regular file.'}
  $targetFile=Join-Path $destination $relative
  $null=New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($targetFile)) -Force
  Copy-Item -LiteralPath $sourceFile -Destination $targetFile
 }
}

function Resolve-TokenForgePackagePath([string]$Path) {
 $provider=$drive=$null
 $absolute=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path,[ref]$provider,[ref]$drive)
 if($provider.Name -ne 'FileSystem'){throw 'A filesystem package path is required.'}
 return $absolute
}

function Assert-TokenForgePackageCheckout([string]$SourceRoot) {
 # Check exact bytes, including line endings that git diff may normalize.
 $inputs=@('global.json','native','src/TokenForge','docs','scripts','manifests','README.md','SECURITY.md','THIRD-PARTY-NOTICES.md')
 & git -C $SourceRoot diff --quiet --cached HEAD -- @inputs
 if($LASTEXITCODE){throw 'Package index differs from HEAD.'}
 $extra=@(& git -C $SourceRoot ls-files --others --exclude-standard -- native src/TokenForge/Core)
 if($LASTEXITCODE -or $extra.Count){throw 'Unexpected compilation inputs in package checkout.'}
 $tree=@(& git -C $SourceRoot -c core.quotePath=false ls-tree -r HEAD -- @inputs)
 if($LASTEXITCODE -or !$tree.Count){throw 'Missing package source revision.'}
 $files=[Collections.Generic.List[string]]::new()
 $expected=[Collections.Generic.List[string]]::new()
 foreach($line in $tree){
  if($line -cnotmatch '^100(?:644|755) blob ([0-9a-f]+)\t([^"]+)$'){throw 'Unsupported Git package entry.'}
  $expected.Add($Matches[1])
  $files.Add($Matches[2])
 }
 # Bound the argument vector on platforms with short command-line limits.
 for($i=0;$i -lt $files.Count;$i+=64){
  $batch=$files.GetRange($i,[Math]::Min(64,$files.Count-$i)).ToArray()
  $actual=@(& git -C $SourceRoot hash-object --no-filters -- @batch)
  if($LASTEXITCODE -or $actual.Count -ne $batch.Count){throw 'Package source files unavailable.'}
  for($j=0;$j -lt $batch.Count;$j++){
   if($actual[$j] -cne $expected[$i+$j]){throw "Package source differs from HEAD at $($batch[$j])."}
  }
 }
}

# This file is already pinned as a build input by the package provenance checks.
# Only the operator scripts below ship. Keep CI workers and lab tools out of both packages.
function Get-TokenForgePackageManifest {
    param([Parameter(Mandatory)][ValidateSet('Native','Module')][string]$Package)

    $scripts = @(
        'Export-TokenForgeMaintenanceBackup.ps1'
        'Get-TokenForgeCollectorStatus.ps1'
        'Invoke-TokenForge.ps1'
        'Invoke-TokenForgeDiscoveryRun.ps1'
        'Invoke-TokenForgeInventory.ps1'
        'Invoke-TokenForgePublicHealth.ps1'
        'Sync-TokenForgePublicHealth.ps1'
        'Test-TokenForgeOfflinePackage.ps1'
        'Test-TokenForgePublicContribution.ps1'
        'TokenForgeCiState.ps1'
        'TokenForgeDiscoveryCandidate.ps1'
        'TokenForgePublicHealth.ps1'
        'TokenForgePublicHealthSync.ps1'
        'tokenforge.ps1'
    )
    $receipts = @(
        'browser-service-validation-2026-10-11.json'
        'discovery-source-claims-validation-2026-10-13.json'
        'native-authentication-hosted-validation-2026-10-13.json'
        'native-authentication-validation-2026-10-13.json'
        'native-backup-publication-validation-2026-10-11.json'
        'native-browser-cli-validation-2026-10-11.json'
        'native-forget-key-validation-2026-10-10.json'
        'native-fresh-acquisition-validation-2026-10-11.json'
        'native-logout-validation-2026-10-11.json'
        'native-maintenance-backup-validation-2026-10-11.json'
        'native-maintenance-recovery-validation-2026-10-13.json'
        'native-memory-passkey-validation-2026-10-13.json'
        'native-oauth-validation-2026-10-08.json'
        'native-passkey-recovery-validation-2026-10-13.json'
        'native-profile-browser-validation-2026-10-11.json'
        'native-profile-lifecycle-validation-2026-10-11.json'
        'native-profile-os-validation-2026-10-11.json'
        'native-profile-passkey-validation-2026-10-13.json'
        'native-profile-validation-2026-10-10.json'
        'native-request-planning-validation-2026-10-11.json'
        'native-research-coverage-validation-2026-10-13.json'
        'native-scope-planning-validation-2026-10-11.json'
        'native-software-passkey-validation-2026-10-11.json'
        'native-token-policy-validation-2026-10-11.json'
        'native-vault-inspection-validation-2026-10-11.json'
        'native-weekly-report-validation-2026-10-13.json'
        'passkey-adapter-validation-2026-10-13.json'
        'private-file-publication-validation-2026-10-11.json'
        'private-maintenance-validation-2026-10-07.json'
        'profile-core-validation-2026-10-10.json'
        'timestamp-policy-validation-2026-10-11.json'
        'vault-core-validation-2026-10-08.json'
        'vault-file-validation-2026-10-10.json'
        'vault-record-validation-2026-10-11.json'
        'weekly-catalog-cycle-2026-10-07.json'
        'weekly-catalog-cycle-2026-10-13.json'
        'weekly-ci-validation-2026-10-07.json'
        'weekly-usage-observation-2026-10-13.json'
    )
    $files = [ordered]@{ 'THIRD-PARTY-NOTICES.md' = 'THIRD-PARTY-NOTICES.md' }
    $trees = @('src/TokenForge')
    if ($Package -eq 'Native') {
        # The CLI archive has a flat guide layout and a different README.
        $files['README.md'] = 'docs/native-cli.md'
        $guides = @(
            'a1-catalog-search.md'
            'a2-catalog-mcp.md'
            'administrator-assessment.md'
            'discovery-source-claims.md'
            'getting-started.md'
            'goal1-collector.md'
            'goal1-export.md'
            'goal2-change-reports.md'
            'goal3-admin-workflows.md'
            'goal4-bounded-refresh.md'
            'goal4-live-canary.md'
            'goal4-offline-acceptance.md'
            'goal6-operator-runbook.md'
            'linux-installed-catalog-qualification.md'
            'm3-cli-handoff.md'
            'm4-linux-x64-qualification.md'
            'm4-linux-x64-reproduction.md'
            'native-architecture.md'
            'native-authentication-validation.md'
            'native-cli.md'
            'native-passkey-recovery.md'
            'native-releases.md'
            'native-research-coverage.md'
            'os-backed-vault.md'
            'private-maintenance.md'
            'profiles-and-cli.md'
            'research-catalog.md'
            'research-cohorts.md'
            'sqlite-application-catalog.md'
            'sqlite-flow-evidence.md'
            'sqlite-scope-history.md'
            'vm-operational-cycle.md'
            'weekly-ci.md'
        )
        $examples = @(
            'examples/admin-tool-requirements.json'
            'examples/catalog-trusted.json'
            'examples/catalog/applications.json'
            'examples/catalog/applications.non-verified.json'
            'examples/catalog/applications.verified-evidence.json'
        )
        $receipts += @(
            'goal4-live-canary.json'
            'goal4-offline-acceptance.json'
        )
        foreach ($name in $guides + $examples) { $files.Add($name, "docs/$name") }
        $receiptPrefix = ''
    } else {
        # The module preserves the documentation tree, including Markdown only.
        $trees += 'manifests', 'docs'
        $files['README.md'] = 'README.md'
        $files['SECURITY.md'] = 'SECURITY.md'
        $scripts += 'Invoke-TokenForgeLiveComparison.ps1'
        $receipts += @(
            'application-metadata-validation-2026-10-04.json'
            'browser-validation-2026-10-03.json'
            'live-validation-2026-10-02.json'
            'native-validation-2026-10-04.json'
            'os-vault-validation-2026-10-04.json'
            'passkey-validation-2026-10-03.json'
            'preconsent-validation-2026-10-04.json'
            'profile-workflow-validation-2026-10-04.json'
            'research-catalog-validation-2026-10-06.json'
            'research-cohort-validation-2026-10-07.json'
            'scope-workflow-validation-2026-10-04.json'
            'session-validation-2026-10-03.json'
            'signin-sweep-validation-2026-10-04.json'
            'sqlite-catalog-validation-2026-10-07.json'
            'sqlite-flow-validation-2026-10-06.json'
            'sqlite-scope-validation-2026-10-07.json'
            'vault-validation-2026-10-04.json'
        )
        $receiptPrefix = 'docs/'
    }
    foreach ($name in $scripts) { $files.Add("scripts/$name", "scripts/$name") }
    foreach ($name in $receipts) { $files.Add($receiptPrefix + $name, "docs/$name") }
    [pscustomobject]@{ Trees = $trees; Files = $files }
}

function Copy-TokenForgePackageFiles {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Native','Module')][string]$Package,
        [Parameter(Mandatory)][string]$SourceRoot,
        [Parameter(Mandatory)][string]$DestinationRoot
    )
    $ErrorActionPreference = 'Stop'
    $manifest = Get-TokenForgePackageManifest -Package $Package
    foreach ($tree in $manifest.Trees) {
        Copy-TokenForgePackageSource -SourceRoot $SourceRoot -DestinationRoot $DestinationRoot -Prefix $tree
    }
    foreach ($file in $manifest.Files.GetEnumerator()) {
        $target = Join-Path $DestinationRoot $file.Key
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
        [IO.File]::Copy((Join-Path $SourceRoot $file.Value), $target, $false)
    }
}
