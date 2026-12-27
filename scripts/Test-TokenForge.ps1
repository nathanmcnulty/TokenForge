#Requires -Version 7.6
[CmdletBinding()]
param([switch]$SourceOnly, [ValidateNotNullOrWhiteSpace()][string]$PesterManifest)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Import-TokenForgeTestPester.ps1') $PesterManifest
Write-Host ("Selected runtime: PowerShell {0}; {1}; Pester {2}" -f $PSVersionTable.PSVersion, [Runtime.InteropServices.RuntimeInformation]::FrameworkDescription, (Get-Module Pester).Version)
$manifest = Join-Path $PSScriptRoot '../src/TokenForge/TokenForge.psd1'
$null = Test-ModuleManifest $manifest
$tests = Join-Path $PSScriptRoot '../tests'
if ($SourceOnly) {
    if ($env:TOKENFORGE_TEST_NATIVE -or $env:TOKENFORGE_TEST_BASE_PACKAGE) {
        throw 'SourceOnly requires an environment without package fixtures.'
    }
    # These containers require a reviewed package at setup or during execution.
    # Run with the PublicHealth, OfflineCatalog and Lab presets in fresh processes.
    $packageSuites = @(
        'MicrosoftAppsAdapter', 'MicrosoftAppsDiagnostic', 'PublicHealth', 'PublicHealthSync',
        'PublicHealthFinishingReview', 'PublicHealthIndependent', 'PublicHealthPackage',
        'OfflineCatalog', 'CallbackExperiment'
    ) | ForEach-Object { "$_.Tests.ps1" }
    $tests = @(Get-ChildItem -LiteralPath $tests -Filter '*.Tests.ps1' -File -Recurse |
        Where-Object Name -NotIn $packageSuites | Sort-Object FullName | ForEach-Object FullName)
    if (!$tests.Count) { throw 'No source tests found.' }
    Write-Host "Source validation selected $($tests.Count) files. Package suites: $($packageSuites -join ', ')"
}
if ($env:TOKENFORGE_TEST_NATIVE) {
    # Establish the explicit package's credential types before source imports.
    # Source-only bootstrap is exercised separately in fresh-process tests.
    $package = Split-Path (Resolve-Path -LiteralPath $env:TOKENFORGE_TEST_NATIVE).Path -Parent
    $packagedManifest = Join-Path $package 'src/TokenForge/TokenForge.psd1'
    if ((Import-PowerShellDataFile $packagedManifest).ModuleVersion -cne (Import-PowerShellDataFile $manifest).ModuleVersion) { throw 'Test package version differs from source.' }
    if (-not (Test-Path -LiteralPath (Join-Path $package 'src/TokenForge/lib/net10.0/TokenForge.Credentials.dll') -PathType Leaf)) { throw 'A matching .NET 10 package is required.' }
    Import-Module $packagedManifest -Force -ErrorAction Stop
    Remove-Module TokenForge
}
$result = Invoke-Pester -Path $tests -PassThru -Output Detailed
if ($result.FailedCount -gt 0 -or $result.FailedContainersCount -gt 0 -or $result.PassedCount -eq 0) { exit 1 }
