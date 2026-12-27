#Requires -Version 7.6
[CmdletBinding()]
param(
    [ValidateSet('PublicHealth', 'Weekly', 'Native', 'OfflineCatalog', 'Discovery', 'Collector', 'Changes', 'Admin', 'Refresh', 'Lab', 'Publication', 'Attestation', 'Sealer', 'ReleaseReadiness', 'ReleaseGuards', 'PipelineContracts')]
    [string]$Preset = 'Weekly',
    [string]$NativeExecutable,
    [string]$BasePackage,
    [string]$AttestationVerifierPath,
    [string]$AttestationReleaseArchive,
    [string]$ReportPath,
    [string]$HealthNativeExecutable,
    [ValidateNotNullOrWhiteSpace()][string]$PesterManifest
)

$ErrorActionPreference = 'Stop'
if (-not $IsLinux) { throw 'This local validation runner supports Linux only.' }

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$sourceManifest = Join-Path $repo 'src/TokenForge/TokenForge.psd1'
$version = (Import-PowerShellDataFile -LiteralPath $sourceManifest).ModuleVersion
$summary = [ordered]@{
    preset = $Preset
    platform = 'linux'
    version = $version
    powershell = $PSVersionTable.PSVersion.ToString()
    dotnetRuntime = [Runtime.InteropServices.RuntimeInformation]::FrameworkDescription
    pester = $null
    passed = 0
    failed = 0
    skipped = 0
    containersfailed = 0
    code = 'SetupFailed'
    failedTests = @()
}
$previousNative = $env:TOKENFORGE_TEST_NATIVE
$previousPath = $env:PATH
$previousBasePackage = $env:TOKENFORGE_TEST_BASE_PACKAGE
$previousVerifier = $env:TOKENFORGE_TEST_ATTESTATION_VERIFIER
$previousArchive = $env:TOKENFORGE_TEST_ATTESTATION_ARCHIVE
$previousGit = $null
$exe = $null
$reportTarget = $null
$testPaths = @()

function Invoke-PipelineContracts {
    param($Summary, $PesterResult, [string]$CatalogExecutable)
    $suites = foreach ($container in $PesterResult.Containers) {
        [pscustomobject]@{
            name = [IO.Path]::GetFileName($container.Name)
            passed = $container.PassedCount
            failed = $container.FailedCount
            skipped = $container.SkippedCount
            exitStatus = [int]($container.Result -ne 'Passed' -or !$container.PassedCount)
        }
    }

    # The health runtime verifies its own credential assembly in a fresh process.
    $health = & pwsh -NoProfile -NonInteractive -Command {
        param($Path, $Loader, $PesterPath)
        $ErrorActionPreference = 'Stop'
        . $Loader $PesterPath
        $config = New-PesterConfiguration
        $config.Run.Path = $Path
        $config.Run.PassThru = $true
        $config.Run.SkipRun = !$env:TOKENFORGE_TEST_NATIVE
        $config.Output.Verbosity = 'None'
        $result = Invoke-Pester -Configuration $config
        $discoveryOnly = !$env:TOKENFORGE_TEST_NATIVE
        $failed = $result.Result -ne 'Passed' -or !$result.TotalCount -or (!$discoveryOnly -and !$result.PassedCount)
        [pscustomobject]@{
            name = 'PublicHealthSync.Tests.ps1'
            passed = $result.PassedCount
            failed = $result.FailedCount
            skipped = if ($discoveryOnly) { $result.TotalCount } else { $result.SkippedCount }
            discoveryOnly = $discoveryOnly
            exitStatus = [int]$failed
        }
        exit [int]$failed
    } -args (Join-Path $repo 'tests/PublicHealthSync.Tests.ps1'), $pesterLoader, $selectedPester
    $healthStatus = $LASTEXITCODE
    if ($health.name -ne 'PublicHealthSync.Tests.ps1') { throw 'Missing health test result.' }
    $suites += $health
    $catalogArgs = @()
    if ($CatalogExecutable) { $catalogArgs = @('--catalog-native', $CatalogExecutable) }
    $python = & python3 -B (Join-Path $PSScriptRoot 'Invoke-TokenForgePipelineContracts.py') @catalogArgs 2>$null
    $pythonStatus = $LASTEXITCODE
    $suites += ($python | ConvertFrom-Json)
    $Summary.suites = $suites
    foreach ($key in 'passed', 'failed', 'skipped') {
        $Summary[$key] = [int]($suites | Measure-Object -Property $key -Sum).Sum
    }
    if ($healthStatus -or $pythonStatus -or $suites.Count -ne 17 -or $suites.Where({ $_.exitStatus -ne 0 })) {
        $Summary.code = 'TestsFailed'
    }
}

# Track setup stages using fixed codes. Never copy exception details into the summary.
try {
    if ($PSBoundParameters.ContainsKey('HealthNativeExecutable')) {
        $setupReason = 'HealthNativeExecutableInvalid'
        if ($Preset -ne 'PipelineContracts' -or [string]::IsNullOrWhiteSpace($NativeExecutable) -or
            [string]::IsNullOrWhiteSpace($HealthNativeExecutable)) {
            throw 'HealthNativeExecutable requires PipelineContracts and NativeExecutable.'
        }
    }
    if ($Preset -eq 'PublicHealth') {
        $setupReason = 'BasePackageUnavailable'
        if ($PSBoundParameters.ContainsKey('BasePackage')) {
            if ([string]::IsNullOrWhiteSpace($BasePackage) -or
                !(Test-Path -LiteralPath (Join-Path $BasePackage local-package-manifest.json) -PathType Leaf)) {
                throw 'BasePackage requires the original historical manifest.'
            }
            $env:TOKENFORGE_TEST_BASE_PACKAGE=(Resolve-Path -LiteralPath $BasePackage).Path
        } else {
            Remove-Item Env:TOKENFORGE_TEST_BASE_PACKAGE -ErrorAction SilentlyContinue
        }
    }
    if ($Preset -eq 'Attestation') {
        $setupReason = 'AttestationInputUnavailable'
        if ([string]::IsNullOrWhiteSpace($AttestationVerifierPath) -or [string]::IsNullOrWhiteSpace($AttestationReleaseArchive)) { throw 'Attestation requires existing verifier and release archive paths; no install/download fallback.' }
        $env:TOKENFORGE_TEST_ATTESTATION_VERIFIER = (Resolve-Path -LiteralPath $AttestationVerifierPath).Path
        $env:TOKENFORGE_TEST_ATTESTATION_ARCHIVE = (Resolve-Path -LiteralPath $AttestationReleaseArchive).Path
    } else {
        $setupReason = 'AttestationEnvironmentSetupFailed'
        # Other presets cannot accidentally inherit permission to execute an external verifier.
        Remove-Item Env:TOKENFORGE_TEST_ATTESTATION_VERIFIER -ErrorAction SilentlyContinue
        Remove-Item Env:TOKENFORGE_TEST_ATTESTATION_ARCHIVE -ErrorAction SilentlyContinue
    }
    if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
        $setupReason = 'ReportPathInvalid'
        $reportTarget = [IO.Path]::GetFullPath($ReportPath)
        $reportEntry = [IO.FileInfo]::new($reportTarget)
        if ($null -ne $reportEntry.LinkTarget -or (Test-Path -LiteralPath $reportTarget)) {
            $setupReason = 'ReportPathOccupied'
            throw 'ReportPath already exists; reports are never overwritten.'
        }
        $parent = Split-Path -Parent $reportTarget
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'ReportPath parent directory must already exist.' }
        $cursor = Get-Item -LiteralPath $parent -Force
        while ($null -ne $cursor) {
            if ($cursor.LinkType) { throw 'ReportPath cannot be inside a linked directory.' }
            $cursor = if ($cursor.Parent) { Get-Item -LiteralPath $cursor.Parent.FullName -Force } else { $null }
        }
    }
    if ($Preset -in 'OfflineCatalog', 'PipelineContracts') {
        $setupReason = 'GitEnvironmentSetupFailed'
        $previousGit = @(Get-ChildItem Env:GIT_*)
        Remove-Item Env:GIT_*
        $env:GIT_CONFIG_NOSYSTEM = '1'
        $env:GIT_CONFIG_GLOBAL = '/dev/null'
        $env:GIT_TERMINAL_PROMPT = '0'
        if ($Preset -eq 'OfflineCatalog') {
            $env:GIT_ALLOW_PROTOCOL = ''
            $env:GIT_TEMPLATE_DIR = ''
            # The walkthrough, matrix and scope fixtures start child shells by name.
            $env:PATH = $PSHOME + [IO.Path]::PathSeparator + $previousPath
        }
        if ($PSBoundParameters.ContainsKey('NativeExecutable') -and [string]::IsNullOrWhiteSpace($NativeExecutable)) {
            $setupReason = 'NativeExecutableInvalid'
            throw 'Supply a nonblank NativeExecutable path or omit the parameter.'
        }
        $setupReason = 'PythonUnavailable'
        $summary.python = & python3 -B -c 'import platform; print(platform.python_version())'
        if ($LASTEXITCODE -or !$summary.python) { throw 'Python 3 is required.' }
        Remove-Item Env:TOKENFORGE_TEST_NATIVE -ErrorAction SilentlyContinue
    }
    if ($Preset -ne 'ReleaseGuards' -and ($Preset -ne 'PipelineContracts' -or $NativeExecutable)) {
        $setupReason = 'NativeExecutableRequired'
        if ([string]::IsNullOrWhiteSpace($NativeExecutable)) { throw 'NativeExecutable is required for this preset.' }
        $setupReason = 'NativeExecutableUnavailable'
        $exe = (Resolve-Path -LiteralPath $NativeExecutable).Path
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'NativeExecutable must be an existing Linux executable file.' }
        $setupReason = 'NativeExecutablePermissionInvalid'
        $executeBits = [IO.UnixFileMode]::UserExecute -bor [IO.UnixFileMode]::GroupExecute -bor [IO.UnixFileMode]::OtherExecute
        if (([IO.File]::GetUnixFileMode($exe) -band $executeBits) -eq 0) { throw 'NativeExecutable must have an execute permission bit.' }
        $setupReason = 'PackagedManifestInvalid'
        $packageRoot = Split-Path -Parent $exe
        $packagedManifest = Join-Path $packageRoot 'src/TokenForge/TokenForge.psd1'
        if (-not (Test-Path -LiteralPath $packagedManifest -PathType Leaf)) { throw 'The packaged TokenForge module manifest is missing.' }
        $packagedVersion = (Import-PowerShellDataFile -LiteralPath $packagedManifest).ModuleVersion
        if ($packagedVersion -cne $version) {
            $setupReason = 'PackagedVersionMismatch'
            throw 'The packaged TokenForge module version does not match the source module.'
        }
        $setupReason = 'PackagedModuleSetupFailed'
        $env:TOKENFORGE_TEST_NATIVE = $exe
        if ($Preset -eq 'PipelineContracts') {
            if ($HealthNativeExecutable) {
                $setupReason = 'HealthNativeExecutableInvalid'
                $healthExe = (Resolve-Path -LiteralPath $HealthNativeExecutable).Path
                if (-not [IO.File]::Exists($healthExe) -or ([IO.File]::GetUnixFileMode($healthExe) -band $executeBits) -eq 0) {
                    throw 'The health executable must be an executable file.'
                }
                $env:TOKENFORGE_TEST_NATIVE = $healthExe
            }
            # Both the Pester child and Python projectors launch pwsh by name.
            # Probe the same runtime in isolation before any suites run.
            $env:PATH = $PSHOME + [IO.Path]::PathSeparator + $previousPath
            $setupReason = 'HealthRuntimeUnavailable'
            & pwsh -NoProfile -NonInteractive -Command {
                param($HealthScript)
                $ErrorActionPreference = 'Stop'
                try {
                    . $HealthScript
                    Initialize-TokenForgeHealthRuntime $env:TOKENFORGE_TEST_NATIVE
                } catch { exit 1 }
            } -args (Join-Path $PSScriptRoot 'TokenForgePublicHealth.ps1') *> $null
            if ($LASTEXITCODE -ne 0) { throw 'Pipeline contracts require a reviewed public health runtime.' }
        } else {
            Import-Module $packagedManifest -Force -ErrorAction Stop
            Remove-Module TokenForge -ErrorAction SilentlyContinue
        }
    }
    $setupReason = 'TestPathsInvalid'
    $testPaths = switch ($Preset) {
        'PublicHealth' { @('./tests/MicrosoftAppsAdapter.Tests.ps1', './tests/ApplicationEvidence.Tests.ps1', './tests/MicrosoftAppsDiagnostic.Tests.ps1', './tests/PublicHealthFinishingReview.Tests.ps1', './tests/PublicHealthPackage.Tests.ps1', './tests/PublicHealth.Tests.ps1', './tests/PublicHealthSync.Tests.ps1', './tests/PublicHealthIndependent.Tests.ps1', './tests/DiscoveryClaims.Tests.ps1', './tests/ApplicationMetadata.Tests.ps1', './tests/SqliteCatalog.Tests.ps1', './tests/CatalogDownload.Tests.ps1', './tests/WeeklyCli.Tests.ps1') }
        'PipelineContracts' {
            @('./tests/SignIns.Tests.ps1', './tests/GraphSignInCollector.Tests.ps1',
              './tests/PublicationWriter.Tests.ps1', './tests/PublicationRecovery.Tests.ps1',
              './tests/PublicationGitProtocol.Tests.ps1')
        }
        'Weekly' {
            @('./tests/WeeklyCli.Tests.ps1', './tests/NativeWeekly.Tests.ps1', './tests/CiWeekly.Tests.ps1', './tests/CredentialBootstrap.Tests.ps1', './tests/RuntimeAssemblyIdentity.Tests.ps1')
        }
        'Lab' { @('./tests/CallbackExperiment.Tests.ps1', './tests/ScopeCandidates.Tests.ps1', './tests/NativeScopePlanning.Tests.ps1') }
        'Refresh' { @('./tests/RefreshPlanning.Tests.ps1', './tests/RefreshGrantDependencies.Tests.ps1', './tests/NativeRefresh.Tests.ps1', './tests/CiEvidenceQueue.Tests.ps1') }
        'Admin' { @('./tests/ArmAssessment.Tests.ps1', './tests/AdminWorkflows.Tests.ps1', './tests/NativeAdminWorkflows.Tests.ps1') }
        'Changes' { @('./tests/ChangeReports.Tests.ps1', './tests/NativeChangeReports.Tests.ps1') }
        'Collector' { @('./tests/VmCycle.Tests.ps1', './tests/CollectorSafety.Tests.ps1', './tests/CollectorNativeSafety.Tests.ps1', './tests/OperationBudget.Tests.ps1', './tests/DiscoveryCandidate.Tests.ps1', './tests/DiscoveryCandidateNative.Tests.ps1', './tests/CollectorKill.Tests.ps1') }
        'Discovery' { @('./tests/DiscoveryRun.Tests.ps1', './tests/DiscoveryStatus.Tests.ps1', './tests/DiscoveryReport.Tests.ps1', './tests/DiscoveryBootstrap.Tests.ps1', './tests/InventoryCheckpoint.Tests.ps1', './tests/InventoryShape.Tests.ps1', './tests/ProbeReadBounds.Tests.ps1', './tests/RoleOrigin.Tests.ps1', './tests/ResearchCohort.Tests.ps1', './tests/ResearchChunkPending.Tests.ps1', './tests/PublicPermissions.Tests.ps1', './tests/PermissionIdentifiers.Tests.ps1', './tests/RegistrationResume.Tests.ps1') }
        'OfflineCatalog' {
            @('./tests/OfflineCatalog.Tests.ps1', './tests/PublishedCatalogJson.Tests.ps1',
              './tests/PublishedCatalogEnvelope.Tests.ps1')
        }
        'Native' {
            $workflow = Get-Content -LiteralPath (Join-Path $repo '.github/workflows/native.yml') -Raw
            $match = [regex]::Match($workflow, '(?m)^\s*\$result\s*=\s*Invoke-Pester\s+(.+?)\s+-PassThru\b')
            if (-not $match.Success) { throw 'The fixed Invoke-Pester path list was not found in native.yml.' }
            $paths = @($match.Groups[1].Value -split ',' | ForEach-Object { $_.Trim() })
            if (-not $paths.Count -or @($paths | Select-Object -Unique).Count -ne $paths.Count) { throw 'The native.yml Pester path list is empty or contains duplicates.' }
            foreach ($path in $paths) {
                if ($path -cnotmatch '^\./tests/[A-Za-z0-9_.-]+\.Tests\.ps1$' -or -not (Test-Path -LiteralPath (Join-Path $repo $path.Substring(2)) -PathType Leaf)) {
                    throw 'The native.yml Pester list contains a missing or disallowed test path.'
                }
            }
            $paths
        }
        'Publication' { @('./tests/PublicationAdapter.Tests.ps1', './tests/PublicationWriter.Tests.ps1', './tests/PublicationGitProtocol.Tests.ps1', './tests/PublicationRecovery.Tests.ps1', './tests/DiscoveryCandidate.Tests.ps1', './tests/ReleaseReadinessPolicy.Tests.ps1') }
        'Sealer' { @('./tests/Sealer.Tests.ps1', './tests/SealerPolicy.Tests.ps1', './tests/PublicationAdapter.Tests.ps1', './tests/DiscoveryCandidate.Tests.ps1', './tests/ReleaseReadinessPolicy.Tests.ps1') }
        'Attestation' { @('./tests/AttestationVerifier.Tests.ps1', './tests/PublicationAdapter.Tests.ps1', './tests/ReleaseReadinessPolicy.Tests.ps1') }
        'ReleaseReadiness' { @('./tests/ReleaseSource.Tests.ps1', './tests/ReleaseAssets.Tests.ps1', './tests/PublicationRecovery.Tests.ps1', './tests/ReleaseReadinessPolicy.Tests.ps1', './tests/NativeStorage.Tests.ps1') }
        'ReleaseGuards' { @('./tests/ReleaseSource.Tests.ps1', './tests/ReleaseAssets.Tests.ps1') }
    }

    $setupReason = 'PesterSetupFailed'
    $pesterLoader = Join-Path $PSScriptRoot 'Import-TokenForgeTestPester.ps1'
    . $pesterLoader $PesterManifest
    $selectedPester = Join-Path (Get-Module Pester).ModuleBase 'Pester.psd1'
    $summary.pester = (Get-Module Pester).Version.ToString()
    $summary.code = 'Ready'
} catch {
    $summary.code = 'SetupFailed'
    $summary.reason = $setupReason
}

try {
    if ($summary.code -eq 'SetupFailed') { throw 'setup failed' }
    $absoluteTestPaths = @($testPaths | ForEach-Object { [IO.Path]::GetFullPath((Join-Path $repo $_.Substring(2))) })
    $result = Invoke-Pester -Path $absoluteTestPaths -PassThru -Output None
    $summary.passed = [int]$result.PassedCount
    $summary.failed = [int]$result.FailedCount
    $summary.skipped = [int]$result.SkippedCount
    $summary.containersfailed = [int]$result.FailedContainersCount
    $allowedPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($path in $absoluteTestPaths) { $null = $allowedPaths.Add($path) }
    $locations = [Collections.Generic.List[object]]::new()
    $seenLocations = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($failedTest in @($result.Failed)) {
        $file = $failedTest.ScriptBlock.Ast.Extent.File
        $line = $failedTest.ScriptBlock.Ast.Extent.StartLineNumber
        if ([string]::IsNullOrWhiteSpace($file) -or $line -lt 1) { continue }
        $fullFile = [IO.Path]::GetFullPath($file)
        if (-not $allowedPaths.Contains($fullFile)) { continue }
        $locationKey = "$([IO.Path]::GetFileName($fullFile))`:$line"
        if ($seenLocations.Add($locationKey)) {
            $locations.Add([pscustomobject]@{ file = [IO.Path]::GetFileName($fullFile); line = [int]$line })
            if ($locations.Count -ge 32) { break }
        }
    }
    $summary.failedTests = @($locations.ToArray())
    $catalogIncomplete = $Preset -eq 'OfflineCatalog' -and (
        $result.Result -ne 'Passed' -or $result.PassedCount -ne $result.TotalCount -or
        $result.Containers.Count -ne $absoluteTestPaths.Count -or
        $result.Containers.Where({ !$_.PassedCount })
    )
    if (($summary.passed + $summary.failed + $summary.skipped) -eq 0) {
        $summary.code = 'NoTestsExecuted'
        $summary.failed = 1
    } elseif ($catalogIncomplete -or $summary.failed -gt 0 -or $summary.containersfailed -gt 0 -or $summary.passed -eq 0) {
        $summary.code = 'TestsFailed'
    } else {
        $summary.code = 'Success'
    }
    if ($Preset -eq 'PipelineContracts') { Invoke-PipelineContracts $summary $result $exe }
} catch {
    if ($summary.code -ne 'SetupFailed') { $summary.code = 'TestsFailed' }
    if ($summary.failed -eq 0 -and $summary.containersfailed -eq 0) { $summary.failed = 1 }
} finally {
    $env:PATH = $previousPath
    if ($null -ne $previousGit) {
        Remove-Item Env:GIT_*
        foreach ($entry in $previousGit) {
            [Environment]::SetEnvironmentVariable($entry.Name, $entry.Value)
        }
    }
    if ($null -eq $previousBasePackage) { Remove-Item Env:TOKENFORGE_TEST_BASE_PACKAGE -ErrorAction SilentlyContinue }
    else { $env:TOKENFORGE_TEST_BASE_PACKAGE = $previousBasePackage }
    if ($null -eq $previousNative) { Remove-Item Env:TOKENFORGE_TEST_NATIVE -ErrorAction SilentlyContinue }
    else { $env:TOKENFORGE_TEST_NATIVE = $previousNative }
    if ($null -eq $previousVerifier) { Remove-Item Env:TOKENFORGE_TEST_ATTESTATION_VERIFIER -ErrorAction SilentlyContinue }
    else { $env:TOKENFORGE_TEST_ATTESTATION_VERIFIER = $previousVerifier }
    if ($null -eq $previousArchive) { Remove-Item Env:TOKENFORGE_TEST_ATTESTATION_ARCHIVE -ErrorAction SilentlyContinue }
    else { $env:TOKENFORGE_TEST_ATTESTATION_ARCHIVE = $previousArchive }
}

if ($Preset -eq 'PipelineContracts') { $summary.exitStatus = [int]($summary.code -ne 'Success') }
if ($null -ne $reportTarget -and $summary.code -ne 'SetupFailed') {
    try {
        $json = $summary | ConvertTo-Json -Compress
        $stream = [IO.File]::Open($reportTarget, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json + [Environment]::NewLine)
            $stream.Write($bytes, 0, $bytes.Length)
        } finally { $stream.Dispose() }
    } catch {
        $summary.code = 'ReportWriteFailed'
        if ($Preset -eq 'PipelineContracts') { $summary.exitStatus = 1 }
        if ($summary.failed -eq 0) { $summary.failed = 1 }
    }
}
$json = $summary | ConvertTo-Json -Compress
Write-Output $json
if ($summary.code -ne 'Success') { exit 1 }
