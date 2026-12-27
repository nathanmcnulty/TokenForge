#Requires -Version 7.6
# Each sample parses one synthetic response in a fresh Linux pwsh process.
# Wall time excludes input generation. Peak RSS includes the process and input.
# Use -Warm to initialize the selected parser on a tiny response before timing.
[CmdletBinding()]
param(
    [ValidateRange(1, 100000)][int]$Rows = 25000,
    [ValidateRange(1, 20)][int]$Runs = 3,
    [switch]$Warm,
    [ValidateSet('Baseline', 'Candidate')][string]$Parser
)

$ErrorActionPreference = 'Stop'
if (!$IsLinux) { throw 'Run on Linux.' }
if (!$Parser) {
    $samples = foreach ($run in 1..$Runs) {
        foreach ($mode in 'Baseline', 'Candidate') {
            $line = & (Join-Path $PSHOME pwsh) -NoProfile -NonInteractive -File $PSCommandPath `
                -Rows $Rows -Parser $mode -Warm:$Warm
            if ($LASTEXITCODE) { throw "Failed $mode run $run." }
            $line | ConvertFrom-Json
        }
    }
    ConvertTo-Json -InputObject $samples
    return
}

. (Join-Path $PSScriptRoot '../src/TokenForge/Private/NativeEvidence.ps1')
function Read-Sample([string]$Json) {
    if ($Parser -eq 'Candidate') { return ConvertFrom-TokenForgePublishedJson $Json 64 }

    # Original published catalog parser at c3eb554.
    $options = [Text.Json.JsonDocumentOptions]@{ MaxDepth = 64; AllowDuplicateProperties = $false }
    [Text.Json.JsonDocument]::Parse($Json, $options).Dispose()
    ConvertFrom-Json -InputObject $Json -AsHashtable -Depth 64 -DateKind String -NoEnumerate -ErrorAction Stop
}

$row = @'
{"AppId":"abcdef00-0000-0000-0000-000000000001","Partition":"Verified",
"VerificationEvidence":{"EvidenceSource":"example","ObservedAtUtc":"2026-01-01"},
"MatchingEvidence":[{"ObservedAtUtc":"2026-01-01T00:00:00Z","MetadataConflicts":null,
"Claims":[{"Claim":{"Name":"Example","Evidence":"Synthetic"},"MatchingGrants":[]}]}],
"UnknownFields":["SignInAudience","OwnerOutsideTargetTenant"]}
'@
$prefix = '{"SchemaVersion":1,"CatalogRevision":"0123456789abcdef0123456789abcdef01234567","Count":'
$json = $prefix + $Rows + ',"Applications":[' + (($row + ',') * ($Rows - 1)) + $row + ']}'
if ($Warm) { $null = Read-Sample ($prefix + '1,"Applications":[' + $row + ']}') }
$timer = [Diagnostics.Stopwatch]::StartNew()
$result = Read-Sample $json
$timer.Stop()
$peak = [Diagnostics.Process]::GetCurrentProcess().PeakWorkingSet64
if ($result['Count'] -ne $Rows -or $result.Applications.Length -ne $Rows -or
    $result.Applications[-1].MatchingEvidence[0].ObservedAtUtc -isnot [string]) {
    throw 'Unexpected parser result.'
}
[ordered]@{
    parser = $Parser
    warm = $Warm.IsPresent
    rows = $Rows
    bytes = [Text.Encoding]::UTF8.GetByteCount($json)
    wallMs = [Math]::Round($timer.Elapsed.TotalMilliseconds, 2)
    peakMiB = [Math]::Round($peak / 1MB, 2)
} | ConvertTo-Json -Compress
