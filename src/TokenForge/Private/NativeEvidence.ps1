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
        [ValidateRange(1, 60000)][int]$TimeoutMilliseconds = 60000,
        [switch]$PreparePublishedJson)

    $StartInfo.UseShellExecute = $false
    $StartInfo.RedirectStandardOutput = $true
    $StartInfo.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($StartInfo)
    $deadline = [Threading.CancellationTokenSource]::new($TimeoutMilliseconds)
    $outputBuffer = [IO.MemoryStream]::new()
    try {
        $stdout = $process.StandardOutput.BaseStream
        $stderr = $process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null, $deadline.Token)
        # Overlap one-time converter setup with the catalog executable's startup.
        if ($PreparePublishedJson -and !$script:PublishedJsonConverter) { Initialize-TokenForgePublishedJsonConverter }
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

# Compile the recursive JsonElement -> object projection once. PowerShell calls per
# field are expensive on large results, and Add-Type adds compiler startup to small queries.
$script:PublishedJsonConverter = $null
function Initialize-TokenForgePublishedJsonConverter {
    $expr = [Linq.Expressions.Expression]
    $value = $expr::Parameter([Text.Json.JsonElement])
    $convert = $expr::Variable([Func[Text.Json.JsonElement, object]])

    # Build the same ordered, case-sensitive tables as ConvertFrom-Json -AsHashtable.
    # Use Add(key, value) directly so keys such as Count, Keys and '' remain data.
    $fields = $expr::Variable([Management.Automation.OrderedHashtable])
    $properties = $expr::Variable([Text.Json.JsonElement+ObjectEnumerator])
    $property = $expr::Property($properties, 'Current')
    $done = $expr::Label()
    $readObject = $expr::Block([Linq.Expressions.ParameterExpression[]]@($fields, $properties),
        $expr::Assign($fields, $expr::Call([Activator], 'CreateInstance', @($fields.Type))),
        $expr::Assign($properties, $expr::Call($value, 'EnumerateObject', $null)),
        $expr::Loop($expr::IfThenElse($expr::Call($properties, 'MoveNext', $null),
            $expr::Call($fields, 'Add', $null, $expr::Property($property, 'Name'),
                $expr::Invoke($convert, $expr::Property($property, 'Value'))),
            $expr::Break($done)), $done),
        $fields)

    # Select(convert).ToArray() preserves nulls and nested empty or singleton arrays.
    $items = $expr::Convert($expr::Call($value, 'EnumerateArray', $null),
        [Collections.Generic.IEnumerable[Text.Json.JsonElement]])
    $readArray = $expr::Call([Linq.Enumerable], 'ToArray', @([object]),
        $expr::Call([Linq.Enumerable], 'Select', @([Text.Json.JsonElement], [object]), $items, $convert))

    # Only non-Int64 numbers need the original spelling to distinguish 1e0 from a big integer.
    $token = $expr::Variable([string])
    $marker = $expr::Call($token, 'IndexOfAny', $null, $expr::Constant([char[]]'.eE'))
    # Preserve ConvertFrom-Json's 380-character limit (including the sign) on large integers.
    $bigInteger = $expr::Condition(
        $expr::GreaterThan($expr::Property($token, 'Length'), $expr::Constant(380)),
        $expr::Throw($expr::Call([Activator], 'CreateInstance', @([Text.Json.JsonException])), [object]),
        $expr::Convert($expr::Call([bigint], 'Parse', $null, $token,
            $expr::Constant([Globalization.CultureInfo]::InvariantCulture)), [object]))
    $otherNumber = $expr::Block([Linq.Expressions.ParameterExpression[]]@($token),
        $expr::Assign($token, $expr::Call($value, 'GetRawText', $null)),
        $expr::Condition($expr::Equal($marker, $expr::Constant(-1)), $bigInteger,
            $expr::Convert($expr::Call($value, 'GetDouble', $null), [object])))
    $integer = $expr::Variable([long])
    $readNumber = $expr::Block([Linq.Expressions.ParameterExpression[]]@($integer),
        $expr::Condition($expr::Call($value, 'TryGetInt64', $null, $integer),
            $expr::Convert($integer, [object]), $otherNumber))

    $cases = [Linq.Expressions.SwitchCase[]]@(
        $expr::SwitchCase($readObject, $expr::Constant([Text.Json.JsonValueKind]::Object))
        $expr::SwitchCase($readArray, $expr::Constant([Text.Json.JsonValueKind]::Array))
        $expr::SwitchCase($readNumber, $expr::Constant([Text.Json.JsonValueKind]::Number))
        $expr::SwitchCase($expr::Call($value, 'GetString', $null), $expr::Constant([Text.Json.JsonValueKind]::String))
        $expr::SwitchCase($expr::Constant($true, [object]), $expr::Constant([Text.Json.JsonValueKind]::True))
        $expr::SwitchCase($expr::Constant($false, [object]), $expr::Constant([Text.Json.JsonValueKind]::False))
    )
    $body = $expr::Switch([object], $expr::Property($value, 'ValueKind'), $expr::Constant($null), $null, $cases)
    # Capture the delegate in its own scope so child values use the same switch.
    $factory = $expr::Block([Linq.Expressions.ParameterExpression[]]@($convert),
        $expr::Assign($convert, $expr::Lambda($body, $value)))
    $script:PublishedJsonConverter = $expr::Lambda($factory).Compile().Invoke()
}

function ConvertFrom-TokenForgePublishedJson {
    param([string]$Json, [ValidateSet(64, 67)][int]$Depth)

    $options = [Text.Json.JsonDocumentOptions]@{ MaxDepth = $Depth; AllowDuplicateProperties = $false }
    $document = [Text.Json.JsonDocument]::Parse($Json, $options)
    try {
        if ($document.RootElement.ValueKind -ne [Text.Json.JsonValueKind]::Object) { throw 'Invalid catalog result.' }
        if (!$script:PublishedJsonConverter) { Initialize-TokenForgePublishedJsonConverter }
        $script:PublishedJsonConverter.Invoke($document.RootElement)
    } finally {
        $document.Dispose()
    }
}

function Assert-TokenForgePrivateScopeAudit {
    param($Audit, [string]$AppId, [string]$ResourceId, [int]$ObservationCount)

    $fields = 'Sha256', 'Metadata', 'CatalogVerification', 'PublishedPermissionClaims',
        'TenantConsentEvidence', 'TokenScopeObservations', 'ScopeSourceSha256'
    foreach ($field in $fields) {
        if (!$Audit.Contains($field)) { throw 'Missing private audit field.' }
    }
    $hashes = $Audit['ScopeSourceSha256']
    if ($Audit.psbase.Count -ne $fields.Length -or $Audit['Sha256'] -isnot [string] -or
        $Audit['Sha256'] -cnotmatch '\A[a-f0-9]{64}\z' -or $hashes -isnot [Collections.IDictionary]) {
        throw 'Invalid private scope audit.'
    }
    $metadata = $Audit['Metadata']
    $verification = $Audit['CatalogVerification']
    if (!(($null -eq $metadata -and $null -eq $verification) -or
          ($metadata -is [Collections.IDictionary] -and $verification -is [Collections.IDictionary]))) {
        throw 'Invalid private audit client.'
    }
    $claims = $Audit['PublishedPermissionClaims']
    $consent = $Audit['TenantConsentEvidence']
    $tokens = $Audit['TokenScopeObservations']
    # A known client can have no audited pair. Grant-only pairs have an empty token array.
    if ($null -eq $tokens) {
        if ($null -ne $claims -or $null -ne $consent -or $ObservationCount -or $hashes.psbase.Count) {
            throw 'Invalid private audit miss.'
        }
        return
    }
    if ($null -eq $metadata -or $claims -isnot [array] -or $tokens -isnot [array] -or
        $tokens.Length -ne $ObservationCount -or $consent -isnot [Collections.IDictionary] -or
        $consent['observations'] -isnot [array]) { throw 'Invalid private audit pair.' }
    $status = if ($consent['observations'].Length) { 'observed' } else { 'unknown' }
    if (![object]::Equals($consent['status'], $status) -or (!$tokens.Length -and $status -eq 'unknown')) {
        throw 'Invalid private audit consent.'
    }
    $paths = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($row in $tokens) {
        if ($row -isnot [Collections.IDictionary] -or ![object]::Equals($row['ClientId'], $AppId) -or
            ![object]::Equals($row['ResourceId'], $ResourceId) -or $row['SourcePath'] -isnot [string] -or
            !$row['SourcePath'] -or $row.psbase.Count -ne 7 -or
            ![object]::Equals($row['Evidence'], 'AnonymousTenantTokenObservation') -or
            $row['SignatureValidated'] -isnot [bool] -or $row['ObservedAt'] -isnot [string] -or
            $row['Scopes'] -isnot [array]) { throw 'Invalid private audit observation.' }
        foreach ($scope in $row['Scopes']) {
            if ($scope -isnot [string] -or $scope -cnotmatch '\A[A-Za-z0-9_.-]{1,256}\z') {
                throw 'Invalid private audit scope.'
            }
        }
        $null = $paths.Add($row['SourcePath'])
    }
    if ($paths.Count -ne $hashes.psbase.Count) { throw 'Invalid private audit sources.' }
    foreach ($path in $paths) {
        if ($hashes[$path] -isnot [string] -or $hashes[$path] -cnotmatch '\A[a-fA-F0-9]{64}\z') {
            throw 'Invalid private audit source hash.'
        }
    }
}

function Assert-TokenForgeScopeSummary {
    param($Detail)

    $audit = $Detail['Audit']
    if ($null -eq $audit) {
        $token = 'noMatchInSuppliedExport'
        $consent = 'consentEvidenceNotSupplied'
    } elseif ($null -eq $audit['TokenScopeObservations']) {
        $token = $consent = 'outsideSuppliedAudit'
    } else {
        $token = 'noMatchInSuppliedAudit'
        $consent = if ($audit['TenantConsentEvidence']['status'] -ceq 'observed') { 'observed' } else { 'noMatchInSuppliedAudit' }
    }
    if ($Detail['AnonymousObservations'].Length) { $token = 'observed' }
    $lookup = if ($Detail['PublishedClaims']['Count'] -or $token -eq 'observed' -or $consent -eq 'observed') {
        'matched'
    } else { 'noMatchInSuppliedEvidence' }
    $summary = $Detail['EvidenceSummary']
    if ($summary -isnot [Collections.IDictionary] -or $summary.psbase.Count -ne 4 -or
        ![object]::Equals($summary['SnapshotTrust'], 'manifestVerified') -or
        ![object]::Equals($summary['LookupStatus'], $lookup) -or
        ![object]::Equals($summary['TokenScopeStatus'], $token) -or
        ![object]::Equals($summary['TenantConsentStatus'], $consent)) {
        throw 'Invalid scope evidence summary.'
    }
}

function Invoke-TokenForgePublishedCatalog {
    param([string]$NativeExecutablePath, [string[]]$ArgumentList, [string]$CatalogRevision,
        [int]$PageSize, [int]$Offset, [string]$Projection, [switch]$EvidenceSummary, [switch]$ManifestExpected,
        [switch]$Check, [switch]$ScopeEvidenceExpected,
        [string]$ExpectedAppId, [guid[]]$BatchAppIds, [string[]]$BatchScopePairs, [switch]$PrivateScopeAuditExpected)

    $file = Get-Item -LiteralPath $NativeExecutablePath -ErrorAction SilentlyContinue
    if ($file -isnot [IO.FileInfo]) {
        throw 'Published catalog queries require an existing native TokenForge executable. Supply NativeExecutablePath.'
    }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $file.FullName
    foreach ($argument in $ArgumentList) { $start.ArgumentList.Add($argument) }
    try {
        $json = Invoke-TokenForgeNativeJsonProcess $start -Operation 'published catalog' -PreparePublishedJson
        # The batch envelope adds three levels to standalone results.
        $isBatch = $null -ne $BatchAppIds -and $BatchAppIds.Length -gt 0
        $isScopeBatch = $null -ne $BatchScopePairs -and $BatchScopePairs.Length -gt 0
        $depth = if ($isBatch -or $isScopeBatch) { 67 } else { 64 }
        $result = ConvertFrom-TokenForgePublishedJson $json $depth
        if ($result -isnot [Collections.IDictionary] -or
            $result['SchemaVersion'] -isnot [long] -or $result['SchemaVersion'] -ne 1 -or
            ![object]::Equals($result['CatalogRevision'], $CatalogRevision.ToLowerInvariant())) {
            throw 'Invalid catalog result.'
        }
        if ($Check) {
            if ($result.psbase.Count -ne 7 -or ![object]::Equals($result['Succeeded'], $true) -or
                ![object]::Equals($result['ManifestValidated'], $ManifestExpected.IsPresent) -or
                ![object]::Equals($result['ScopeEvidenceLoaded'], $ScopeEvidenceExpected.IsPresent)) {
                throw 'Invalid catalog check summary.'
            }
            foreach ($field in 'VerifiedApplicationCount', 'NonVerifiedApplicationCount') {
                $count = $result[$field]
                if ($count -isnot [long] -or $count -lt 0 -or $count -gt [int]::MaxValue) {
                    throw 'Invalid catalog check count.'
                }
            }
            return $result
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
                        Assert-TokenForgePrivateScopeAudit $detail['Audit'] $expectedId $expectedResource $detail['AnonymousObservations'].Length
                    } elseif ($detail.Contains('Audit') -or $detail['PublicScopeExportSha256'] -isnot [string] -or
                        $detail['PublicScopeExportSha256'] -cnotmatch '\A[a-f0-9]{64}\z') {
                        throw 'Invalid public scope export result.'
                    }
                    foreach ($observation in $detail['AnonymousObservations']) {
                        if ($observation -isnot [Collections.IDictionary] -or $observation['ClientId'] -cne $expectedId -or
                            $observation['ResourceId'] -cne $expectedResource) { throw 'Invalid scope observation pair.' }
                    }
                    if ($EvidenceSummary -or $detail.Contains('EvidenceSummary')) { Assert-TokenForgeScopeSummary $detail }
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
        if ($ExpectedAppId -and $count -gt 1) { throw 'Invalid exact lookup count.' }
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
                ($ExpectedAppId -and ![object]::Equals($application['AppId'], $ExpectedAppId)) -or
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
        $message = 'Native published catalog query failed. Check the executable, snapshot files, revision, trusted manifest and query options. Details suppressed.'
        $failure = [Management.Automation.RuntimeException]::new($message)
        $failure.Data['Code'] = 'OperationFailed'
        # Preserve the error ID and category of the original string throw.
        throw [Management.Automation.ErrorRecord]::new($failure, $message, 'OperationStopped', $message)
    }
}
