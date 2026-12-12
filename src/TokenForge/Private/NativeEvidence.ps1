function Invoke-TokenForgeNativeEvidence {
    param([string]$Path,[ValidateSet('import','export','plan','attempt','update','cohort','cohort-export','pending','checkpoint')][string]$Operation,
        $Document,[string]$PlanFingerprint,[string]$NativeExecutablePath,[switch]$Latest,[string]$TenantFingerprint,[string]$PrincipalFingerprint,[ValidateSet('flows','catalog','evidence')][string]$Domain='flows',[guid]$AppId=[guid]::Empty,[switch]$CurrentOnly,[guid]$ResourceId=[guid]::Empty,[string]$SourcePath,[int]$BatchSize,[guid]$ClientId=[guid]::Empty,[string]$Outcome,[string]$FlowPlanFingerprint,[switch]$RequireExisting)
    if($RequireExisting -and ($Domain -ne 'evidence' -or $Operation -ne 'update')){throw 'Existing-store writes require evidence update.'}
    $full=Resolve-TokenForgeVaultPath $Path -CreateDirectory
    if(-not $NativeExecutablePath){$NativeExecutablePath=Join-Path $script:ModuleRoot $(if($IsWindows){'../../tokenforge.exe'}else{'../../tokenforge'})}
    if(-not(Test-Path -LiteralPath $NativeExecutablePath -PathType Leaf)){throw 'SQLite metadata requires the native TokenForge executable. Supply NativeExecutablePath or use a native package.'}
    $temporary=$null
    try{
        $start=[Diagnostics.ProcessStartInfo]::new();$start.FileName=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($NativeExecutablePath)

        foreach($arg in @($Domain,$Operation,'--database',$full)){$start.ArgumentList.Add($arg)}
        if($Operation -in @('import','update','plan','attempt','cohort')){
            $temporary=Join-Path (Split-Path $full -Parent) ([guid]::NewGuid().ToString()+'.flow-input.json')
            $stream=Open-TokenForgeVaultFile $temporary -Create
            try{$bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Document -Depth 32 -Compress));$stream.Write($bytes,0,$bytes.Length)}finally{$stream.Dispose()}
            $start.ArgumentList.Add('--input');$start.ArgumentList.Add($temporary)
        }
        if($RequireExisting){$start.ArgumentList.Add('--require-existing')}
        if($BatchSize){$start.ArgumentList.Add('--batch-size');$start.ArgumentList.Add($BatchSize.ToString([Globalization.CultureInfo]::InvariantCulture))}
        if($SourcePath){$start.ArgumentList.Add('--source');$start.ArgumentList.Add($SourcePath)}
        if($TenantFingerprint){$start.ArgumentList.Add('--tenant');$start.ArgumentList.Add($TenantFingerprint)}
        if($PrincipalFingerprint){$start.ArgumentList.Add('--principal');$start.ArgumentList.Add($PrincipalFingerprint)}
        if($PlanFingerprint){$start.ArgumentList.Add($(if($Operation -eq 'plan'){'--fingerprint'}else{'--plan'}));$start.ArgumentList.Add($PlanFingerprint)}
        if($FlowPlanFingerprint){$start.ArgumentList.Add('--flow-plan');$start.ArgumentList.Add($FlowPlanFingerprint)}
        if($ClientId -ne [guid]::Empty){$start.ArgumentList.Add('--client');$start.ArgumentList.Add($ClientId.ToString())}
        if($Outcome){$start.ArgumentList.Add('--outcome');$start.ArgumentList.Add($Outcome)}
        if($AppId -ne [guid]::Empty){$start.ArgumentList.Add('--app');$start.ArgumentList.Add($AppId.ToString())}
        if($ResourceId -ne [guid]::Empty){$start.ArgumentList.Add('--resource');$start.ArgumentList.Add($ResourceId.ToString())}
        if($CurrentOnly){$start.ArgumentList.Add('--current')}
        if($Latest){$start.ArgumentList.Add('--latest')}
        $json=Invoke-TokenForgeNativeJsonProcess $start -Operation 'metadata' -TimeoutHint '; check its checkpoint before retrying'
        if($Domain -eq 'catalog' -and $Operation -eq 'export'){[TokenForge.Core.DiscoverySourceClaims]::ReadCatalog($json)}else{$json|ConvertFrom-Json -AsHashtable -Depth 32 -ErrorAction Stop}
    }finally{if($temporary -and (Test-Path -LiteralPath $temporary)){Remove-Item -LiteralPath $temporary -Force}}
}

function Invoke-TokenForgeNativeJsonProcess {
    param([Diagnostics.ProcessStartInfo]$StartInfo, [string]$Operation, [string]$TimeoutHint,
        [ValidateRange(1, 128MB)][int]$MaximumStdoutBytes = 128MB,
        [ValidateRange(1, 60000)][int]$TimeoutMilliseconds = 60000)

    $StartInfo.UseShellExecute = $false
    $StartInfo.RedirectStandardOutput = $true
    $StartInfo.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($StartInfo)
    $deadline = [Threading.CancellationTokenSource]::new($TimeoutMilliseconds)
    $outputBuffer = [IO.MemoryStream]::new()
    try {
        $stdout = $process.StandardOutput.BaseStream
        $stderr = $process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null, $deadline.Token)
        $chunk = [byte[]]::new([Math]::Min(32768L, [long]$MaximumStdoutBytes + 1))
        while ($true) {
            $read = $stdout.ReadAsync($chunk, 0, $chunk.Length, $deadline.Token)
            $count = $read.WaitAsync($deadline.Token).GetAwaiter().GetResult()
            if ($count -eq 0) { break }
            $length = $outputBuffer.Length + $count
            if ($length -gt $MaximumStdoutBytes) {
                throw "Native $Operation operation failed; details suppressed."
            }
            if ($length -gt $outputBuffer.Capacity) {
                $outputBuffer.Capacity = [Math]::Min($MaximumStdoutBytes, [Math]::Max($length, 2L * $outputBuffer.Capacity))
            }
            $outputBuffer.Write($chunk, 0, $count)
        }
        $null = $process.WaitForExitAsync($deadline.Token).GetAwaiter().GetResult()
        $null = $stderr.WaitAsync($deadline.Token).GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) {
            throw "Native $Operation operation failed; details suppressed."
        }
        $outputBuffer.Position = 0
        $reader = [IO.StreamReader]::new($outputBuffer, $process.StandardOutput.CurrentEncoding)
        try { $reader.ReadToEnd() }
        finally { $reader.Dispose() }
    } catch [OperationCanceledException] {
        throw "Native ${Operation} operation timed out${TimeoutHint}."
    } finally {
        try {
            if (-not $process.HasExited) {
                try { $process.Kill($true) }
                catch [InvalidOperationException] { if (-not $process.HasExited) { throw } }
            }
        } finally {
            $process.Dispose()
            $outputBuffer.Dispose()
            $deadline.Dispose()
        }
    }
}

function Invoke-TokenForgePublishedCatalog {
    param([string]$NativeExecutablePath, [string[]]$ArgumentList, [string]$CatalogRevision,
        [int]$PageSize, [int]$Offset, [string]$Projection, [switch]$EvidenceSummary, [switch]$ManifestExpected,
        [guid[]]$BatchAppIds, [string[]]$BatchScopePairs, [switch]$PrivateScopeAuditExpected)

    $file = Get-Item -LiteralPath $NativeExecutablePath -ErrorAction SilentlyContinue
    if ($file -isnot [IO.FileInfo]) {
        throw 'Published catalog queries require an existing native TokenForge executable. Supply NativeExecutablePath.'
    }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $file.FullName
    foreach ($argument in $ArgumentList) { $start.ArgumentList.Add($argument) }
    try {
        $json = Invoke-TokenForgeNativeJsonProcess $start -Operation 'published catalog'
        # The batch envelope adds three levels to standalone results.
        $isBatch = $null -ne $BatchAppIds -and $BatchAppIds.Length -gt 0
        $isScopeBatch = $null -ne $BatchScopePairs -and $BatchScopePairs.Length -gt 0
        $depth = if ($isBatch -or $isScopeBatch) { 67 } else { 64 }
        $result = ConvertFrom-Json -InputObject $json -AsHashtable -Depth $depth -DateKind String -NoEnumerate -ErrorAction Stop
        if ($result -isnot [Collections.IDictionary] -or
            $result['SchemaVersion'] -isnot [long] -or $result['SchemaVersion'] -ne 1 -or
            $result['CatalogRevision'] -cne $CatalogRevision.ToLowerInvariant()) {
            throw 'Invalid catalog result.'
        }
        if ($isBatch -or $isScopeBatch) {
            $rows = $result['Results']
            $expectedCount = if ($isScopeBatch) { $BatchScopePairs.Length } else { $BatchAppIds.Length }
            if ($rows -isnot [array] -or $rows.Length -ne $expectedCount) { throw 'Invalid catalog batch.' }
            for ($index = 0; $index -lt $rows.Length; $index++) {
                $row = $rows[$index]
                if ($isScopeBatch) {
                    $expectedId, $expectedResource = $BatchScopePairs[$index].ToLowerInvariant().Split('/')
                } else {
                    $expectedId = $BatchAppIds[$index].ToString()
                }
                if ($row -isnot [Collections.IDictionary] -or $row['AppId'] -cne $expectedId) {
                    throw 'Invalid catalog batch application.'
                }
                $detail = $row['Result']
                if ($isScopeBatch) {
                    $version = if ($PrivateScopeAuditExpected) { 2 } else { 1 }
                    if ($row['ResourceId'] -cne $expectedResource -or $detail -isnot [Collections.IDictionary] -or
                        $detail['SchemaVersion'] -isnot [long] -or $detail['SchemaVersion'] -ne $version -or
                        $detail['CatalogRevision'] -cne $result['CatalogRevision'] -or $detail['AppId'] -cne $expectedId -or
                        $detail['ResourceId'] -cne $expectedResource -or $detail['AnonymousObservations'] -isnot [array]) {
                        throw 'Invalid scope evidence pair.'
                    }
                    if ($PrivateScopeAuditExpected) {
                        if ($detail['Audit'] -isnot [Collections.IDictionary] -or !$detail.Contains('PublicScopeExportSha256') -or
                            $null -ne $detail['PublicScopeExportSha256']) { throw 'Invalid private scope audit result.' }
                    } elseif ($detail.Contains('Audit') -or $detail['PublicScopeExportSha256'] -cnotmatch '^[a-f0-9]{64}$') {
                        throw 'Invalid public scope export result.'
                    }
                    foreach ($observation in $detail['AnonymousObservations']) {
                        if ($observation -isnot [Collections.IDictionary] -or $observation['ClientId'] -cne $expectedId -or
                            $observation['ResourceId'] -cne $expectedResource) { throw 'Invalid scope observation pair.' }
                    }
                    if ($EvidenceSummary -and ($detail['EvidenceSummary'] -isnot [Collections.IDictionary] -or
                        $detail['EvidenceSummary']['SnapshotTrust'] -cne 'manifestVerified')) { throw 'Invalid scope evidence summary.' }
                    $detail = $detail['PublishedClaims']
                }
                if ($detail -isnot [Collections.IDictionary] -or $detail['SchemaVersion'] -isnot [long] -or
                    $detail['SchemaVersion'] -ne 1 -or $detail['CatalogRevision'] -cne $result['CatalogRevision'] -or
                    $detail['Applications'] -isnot [array] -or $detail['Count'] -isnot [long] -or
                    $detail['Count'] -gt 1 -or $detail['Count'] -ne $detail['Applications'].Length) {
                    throw 'Invalid catalog batch result.'
                }
                foreach ($application in $detail['Applications']) {
                    if ($application -isnot [Collections.IDictionary] -or $application['AppId'] -cne $expectedId -or
                        $application['MatchingEvidence'] -isnot [array] -or $application.Contains('MatchedNames')) {
                        throw 'Invalid catalog batch application.'
                    }
                }
            }
            return $result
        }
        if ($result['Applications'] -isnot [array] -or $result['Count'] -isnot [long] -or $result['Count'] -lt 0) {
            throw 'Invalid catalog result.'
        }
        $count = $result['Count']
        $length = $result['Applications'].Length
        if ($PageSize) {
            $expectedLength = [Math]::Min([long]$PageSize, [Math]::Max(0L, $count - $Offset))
            $expectedNext = if ($Offset + $expectedLength -lt $count) { $Offset + $expectedLength }
            $next = $result['NextOffset']
            if ($result['PageSize'] -isnot [long] -or $result['PageSize'] -ne $PageSize -or
                $result['Offset'] -isnot [long] -or $result['Offset'] -ne $Offset -or
                $length -ne $expectedLength -or !$result.Contains('NextOffset') -or
                ($null -ne $next -and $next -isnot [long]) -or $next -ne $expectedNext) {
                throw 'Invalid catalog page.'
            }
        } elseif ($count -ne $length) {
            throw 'Invalid catalog result.'
        }
        $expected, $unexpected = if ($Projection -eq 'Compact') {
            'MatchedNames', 'MatchingEvidence'
        } else {
            'MatchingEvidence', 'MatchedNames'
        }
        foreach ($application in $result['Applications']) {
            if ($application -isnot [Collections.IDictionary] -or
                $application[$expected] -isnot [array] -or $application.Contains($unexpected)) {
                throw 'Invalid catalog result projection.'
            }
        }
        if ($EvidenceSummary) {
            $summary = $result['EvidenceSummary']
            $trust = if ($ManifestExpected) { 'manifestVerified' } else { 'callerLabelled' }
            $match = if ($count) { 'matched' } else { 'noMatchInSelectedPartition' }
            if ($summary -isnot [Collections.IDictionary] -or $summary['SnapshotTrust'] -cne $trust -or
                $summary['LookupStatus'] -cne $match -or $summary['TokenScopeStatus'] -cne 'scopeEvidenceNotRequested' -or
                $summary['TenantConsentStatus'] -cne 'scopeEvidenceNotRequested') {
                throw 'Invalid catalog evidence summary.'
            }
        }
        $result
    } catch {
        throw 'Native published catalog query failed. Check the executable, snapshot files, revision, trusted manifest and query options. Details suppressed.'
    }
}
