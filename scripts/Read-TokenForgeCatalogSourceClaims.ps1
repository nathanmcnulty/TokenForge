[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][string]$CapturePath,
    [Parameter(Mandatory)][string]$Sha256,
    [Parameter(Mandatory)][string]$NativeExecutablePath
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'TokenForgePublicHealth.ps1')
if ($Name -cnotin $script:HealthSources.Keys) { throw 'Unrecognized public source.' }

$bytes = Read-TokenForgeHealthBytes $CapturePath $script:HealthLimits.SourceBytes
if ((Get-TokenForgeHealthHash $bytes) -cne $Sha256) { throw 'Capture digest mismatch.' }
Initialize-TokenForgeHealthRuntime $NativeExecutablePath
$data = Read-TokenForgeHealthJson $bytes
$expectedIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$quarantined = 0
if ($Name -ceq 'microsoftApps') {
    $adapted = ConvertTo-TokenForgeHealthMicrosoftApps $data $Sha256
    $data = $adapted.Records
    $inputCount = $adapted.Accounting.rawRecordCount
    $quarantined = $adapted.Accounting.quarantinedRecordCount
}
$null = Assert-TokenForgeHealthSource $Name $data
switch -CaseSensitive ($Name) {
    'roadtools' {
        $inputCount = $data.apps.Count + $data.resourceidentifiers.Count
        foreach ($id in $data.apps.Keys) {
            if ([guid]$id -ne [guid]::Empty) { $null = $expectedIds.Add($id) }
            foreach ($resource in $data.apps[$id].scopes.Keys) { $null = $expectedIds.Add($resource) }
        }
        foreach ($resource in $data.resourceidentifiers.Values) { $null = $expectedIds.Add($resource) }
    }
    'microsoftApps' {
        foreach ($row in $data) { $null = $expectedIds.Add($row.AppId) }
    }
    'resources' {
        $inputCount = $data.Count
        foreach ($row in $data) { $null = $expectedIds.Add($row.resourceId) }
    }
}
$catalogPath = [IO.Path]::GetTempFileName()
try {
    $projection = Invoke-TokenForgeHealthProjection -Data @{$Name = $data} -CatalogPath $catalogPath -Now '2000-01-01T00:00:00Z'
    if (-not $projection.Valid) { throw 'Public source projection failed.' }
    $rows = [ordered]@{}
    foreach ($row in $projection.Discovery.Applications) {
        $rows[$row.AppId] = @($row.SourceClaims)
    }
    ConvertTo-Json -InputObject ([ordered]@{
        inputRecordCount = $inputCount
        quarantinedRecordCount = $quarantined
        projectionComplete = $expectedIds.SetEquals([string[]]@($rows.Keys))
        applications = $rows
    }) -Depth 32 -Compress
} finally {
    if (Test-Path -LiteralPath $catalogPath) { Remove-Item -LiteralPath $catalogPath -Force }
}
