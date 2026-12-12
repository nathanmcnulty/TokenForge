#Requires -Version 7.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Account,
    [Parameter(Mandatory)][string]$CatalogRepository,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$CatalogCommit,
    [Parameter(Mandatory)][DateTimeOffset]$Since,
    [Parameter(Mandatory)][DateTimeOffset]$Until,
    [Parameter(Mandatory)][string]$CheckpointDirectory,
    [ValidateNotNullOrEmpty()][ValidateSet('interactiveUser','nonInteractiveUser')][string[]]$EventType = @('interactiveUser','nonInteractiveUser'),
    [ValidateSet(1,24)][int]$WindowHours = 24,
    [ValidateRange(1,100)][int]$MaxPagesPerWindow = 40,
    [ValidateRange(0,3)][int]$MaxRetries = 2,
    [ValidateRange(0,120)][int]$MaxRetryDelaySeconds = 30
)

$PSDefaultParameterValues = @{ Disabled = $true }
$ErrorActionPreference = 'Stop'
$DebugPreference = $VerbosePreference = $ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest

$CatalogCommit = $CatalogCommit.ToLowerInvariant()
$EventType = @('interactiveUser','nonInteractiveUser') | Where-Object { $_ -in $EventType }
$Since = $Since.ToUniversalTime()
$Until = $Until.ToUniversalTime()
if ($Since -ge $Until -or ($Until - $Since).TotalDays -gt 31 -or $Until -gt [DateTimeOffset]::UtcNow) {
    throw 'Choose an ordered interval of at most 31 days, ending in the past.'
}
$folder = Get-Item -LiteralPath $CheckpointDirectory
if (-not $folder.PSIsContainer -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Use an existing private checkpoint directory.'
}
if (-not $IsWindows) {
    $privateMode = [IO.UnixFileMode]'UserRead,UserWrite,UserExecute'
    if ([IO.File]::GetUnixFileMode($folder.FullName) -ne $privateMode) { throw 'Use a checkpoint directory with mode 0700.' }
}

function Get-VerifiedContext {
    try {
        $context = Microsoft.Graph.Authentication\Get-MgContext -ErrorAction Stop
        $globalCloud = Microsoft.Graph.Authentication\Get-MgEnvironment -Name Global -ErrorAction Stop
        $checkEnd = $Since.AddHours(1)
        if ($checkEnd -gt $Until) { $checkEnd = $Until }
        $null = & "$PSScriptRoot/New-TokenForgeSignInReadPlan.ps1" -TenantId $TenantId -Context $context `
            -Environment $globalCloud -Since $Since -Until $checkEnd
        if ($context.Account -ine $Account) { throw 'Unexpected account.' }
    } catch {
        throw 'Use the expected account and tenant with an existing delegated process-scoped Global SDK context and AuditLog.Read.All.'
    }
}

function Get-RelativeSignInLink($Link) {
    if ($Link -isnot [string] -or $Link.Length -gt 16384 -or
        $Link -notmatch '\Ahttps://graph\.microsoft\.com(?::443)?(/beta/auditLogs/signIns\?[^#\s]+)\z') { return }
    $relative = $Matches[1]
    $uri = $null
    if ([uri]::TryCreate($Link,[UriKind]::Absolute,[ref]$uri) -and $uri.Scheme -ceq 'https' -and
        $uri.Host -ceq 'graph.microsoft.com' -and $uri.Port -eq 443 -and -not $uri.UserInfo -and
        -not $uri.Fragment -and $uri.AbsolutePath -ieq '/beta/auditLogs/signIns') { return $relative }
}

function Read-GraphPage([Net.Http.HttpResponseMessage]$Response) {
    $limit = 16 * 1024 * 1024
    $stream = $Response.Content.ReadAsStream()
    $memory = [IO.MemoryStream]::new()
    try {
        $buffer = [byte[]]::new(8192)
        while (($size = $stream.Read($buffer,0,$buffer.Length)) -ne 0) {
            if ($memory.Length + $size -gt $limit) { throw 'Page body exceeds limit.' }
            $memory.Write($buffer,0,$size)
        }
        $memory.Position = 0
        $options = [Text.Json.JsonDocumentOptions]::new()
        $options.AllowDuplicateProperties = $false
        $json = [Text.Json.JsonDocument]::Parse($memory,$options)
        try { return ,(ConvertFrom-Json -InputObject $json.RootElement.GetRawText() -AsHashtable -DateKind String -NoEnumerate) }
        finally { $json.Dispose() }
    } finally { $memory.Dispose(); $stream.Dispose() }
}

function Request-SignInPage([string]$Relative) {
    for ($attempt = 0; $attempt -le $MaxRetries; $attempt++) {
        $status = $null
        $retryAfter = $null
        $response = $null
        $graphStatus = $null
        $graphHeaders = $null
        try {
            Get-VerifiedContext
        } catch { return @{ Status='ContextRejected'; Attempts=$attempt; HttpStatus=$null; RetryAfterSeconds=$null } }
        try {
            # A validated relative URI keeps the SDK bound to its built-in Global environment.
            $response = Microsoft.Graph.Authentication\Invoke-MgGraphRequest -Method GET -Uri $Relative `
                -OutputType HttpResponseMessage -StatusCodeVariable graphStatus -ResponseHeadersVariable graphHeaders `
                -SkipHttpErrorCheck -ErrorAction Stop -Debug:$false -Verbose:$false -WarningAction SilentlyContinue -InformationAction Ignore
            $hasMessage = $response -is [Net.Http.HttpResponseMessage]
            $validStatus = $graphStatus -is [int] -and $graphStatus -ge 100 -and $graphStatus -le 599
            if ($hasMessage) {
                $status = [int]$response.StatusCode
                if ($status -lt 100 -or $status -gt 599 -or
                    ($null -ne $graphStatus -and (-not $validStatus -or $graphStatus -ne $status))) {
                    return @{ Status='InvalidHttpStatus'; Attempts=$attempt+1; HttpStatus=$null; RetryAfterSeconds=$null }
                }
                $effective = ($response.RequestMessage)?.RequestUri
                if ($null -eq $effective -or -not (Get-RelativeSignInLink $effective.AbsoluteUri)) {
                    return @{ Status='UnexpectedResponseOrigin'; Attempts=$attempt+1; HttpStatus=$status; RetryAfterSeconds=$null }
                }
            } elseif ($validStatus) {
                # The SDK can emit plain text despite HttpResponseMessage mode. Trust only the fresh HTTP status.
                $status = $graphStatus
            } else {
                return @{ Status='MissingHttpStatus'; Attempts=$attempt+1; HttpStatus=$null; RetryAfterSeconds=$null }
            }
            if ($status -eq 200) {
                if (-not $hasMessage) {
                    return @{ Status='InvalidPage'; Attempts=$attempt+1; HttpStatus=$status; RetryAfterSeconds=$null }
                }
                try { $page = Read-GraphPage $response }
                catch { return @{ Status='InvalidPage'; Attempts=$attempt+1; HttpStatus=$status; RetryAfterSeconds=$null } }
                return @{ Status='Page'; Attempts=$attempt+1; HttpStatus=$status; RetryAfterSeconds=$null; Page=$page }
            }
            if ($status -in @(429,503)) {
                $header = if ($hasMessage) { $response.Headers.RetryAfter } else { $null }
                if ($null -eq $header -and $graphHeaders -is [Collections.IDictionary]) {
                    $headerNames = @($graphHeaders.Keys | Where-Object { $_ -is [string] -and $_ -ieq 'Retry-After' })
                    if ($headerNames.Count) {
                        $headerValues = @($graphHeaders[$headerNames[0]])
                        if ($headerNames.Count -ne 1 -or $headerValues.Count -ne 1 -or $headerValues[0] -isnot [string] -or
                            -not [Net.Http.Headers.RetryConditionHeaderValue]::TryParse($headerValues[0],[ref]$header)) {
                            return @{ Status='InvalidRetryAfter'; Attempts=$attempt+1; HttpStatus=$status; RetryAfterSeconds=$null }
                        }
                    }
                }
                if ($null -ne $header) {
                    $delta = if ($null -ne $header.Delta) { $header.Delta.TotalSeconds } else {
                        ($header.Date - [DateTimeOffset]::UtcNow).TotalSeconds
                    }
                    $retryAfter = [Math]::Max(0,[Math]::Ceiling($delta))
                }
            }
        } catch {
            $failure = if ($_.Exception -is [OperationCanceledException]) { 'TransportTimeout' } else { 'TransportFailure' }
            return @{ Status=$failure; Attempts=$attempt+1; HttpStatus=$status; RetryAfterSeconds=$null }
        } finally {
            if ($response -is [Net.Http.HttpResponseMessage]) { $response.Dispose() }
            $response = $null
            $graphHeaders = $null
        }
        if ($status -notin @(429,503)) {
            $failure = if ($status -in @(401,403)) { 'AccessDenied' } else { 'HttpFailure' }
            return @{ Status=$failure; Attempts=$attempt+1; HttpStatus=$status; RetryAfterSeconds=$retryAfter }
        }
        $delay = if ($null -ne $retryAfter) { $retryAfter } else { [Math]::Pow(2,$attempt) }
        if ($attempt -eq $MaxRetries -or $delay -gt $MaxRetryDelaySeconds) {
            return @{ Status='RetryDeferred'; Attempts=$attempt+1; HttpStatus=$status; RetryAfterSeconds=$delay }
        }
        if ($delay -gt 0) { Start-Sleep -Seconds $delay }
    }
}

function Get-CheckpointKey([string]$Kind,[DateTimeOffset]$Start,[DateTimeOffset]$End) {
    $key = "TokenForgeGraphSignInV1|${TenantId}|${CatalogCommit}|$Kind|$($Start.ToString('o'))|$($End.ToString('o'))"
    [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($key)))
}

$checkpointByteLimit = 32MB

function Save-Checkpoint([string]$Path,$Receipt) {
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Receipt -Depth 16))
    if ($bytes.Length -gt $checkpointByteLimit) { throw 'Checkpoint exceeds size limit.' }
    $temp = "$Path.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        $options = [IO.FileStreamOptions]::new()
        $options.Mode = [IO.FileMode]::CreateNew
        $options.Access = [IO.FileAccess]::Write
        if (-not $IsWindows) { $options.UnixCreateMode = [IO.UnixFileMode]'UserRead,UserWrite' }
        $stream = [IO.FileStream]::new($temp,$options)
        try {
            $stream.Write($bytes)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        [IO.File]::Move($temp,$Path)
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}

function Read-Checkpoint([string]$Path) {
    $saved = Get-Item -LiteralPath $Path
    if ($saved.PSIsContainer -or ($saved.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Invalid checkpoint file.'
    }
    $stream = [IO.File]::Open($saved.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $length = $stream.Length
        if ($length -gt $checkpointByteLimit) { throw 'Checkpoint exceeds size limit.' }
        $bytes = [byte[]]::new([int]$length)
        $stream.ReadExactly($bytes)
        if ($stream.ReadByte() -ne -1) { throw 'Checkpoint grew during reading.' }
        $options = [Text.Json.JsonDocumentOptions]::new()
        $options.AllowDuplicateProperties = $false
        $json = [Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new($bytes),$options)
        try { return ,(ConvertFrom-Json -InputObject $json.RootElement.GetRawText() -AsHashtable -DateKind String -NoEnumerate) }
        finally { $json.Dispose() }
    } finally { $stream.Dispose() }
}

function Assert-CheckpointLabels($Record,$Expected) {
    foreach ($field in $Expected.Keys) {
        if ($Record[$field] -isnot [string] -or $Record[$field] -cne $Expected[$field]) {
            throw 'Invalid checkpoint metadata.'
        }
    }
}

function Assert-CheckpointAggregate($Aggregate,[string]$Kind,[DateTimeOffset]$Start,[DateTimeOffset]$End,[long]$Pages) {
    if ($Aggregate -isnot [Collections.IDictionary] -or $Aggregate.Count -ne 14 -or
        $Aggregate['SchemaVersion'] -isnot [long] -or $Aggregate['SchemaVersion'] -ne 1 -or
        $Aggregate['ReplayComplete'] -isnot [bool] -or -not $Aggregate['ReplayComplete'] -or
        $Aggregate['TenantHistoryComplete'] -isnot [bool] -or $Aggregate['TenantHistoryComplete'] -or
        $Aggregate['Candidates'] -isnot [array] -or $Aggregate['Windows'] -isnot [array] -or
        $Aggregate['Windows'].Count -ne 1) { throw 'Invalid checkpoint aggregate.' }
    Assert-CheckpointLabels $Aggregate @{
        Format='TokenForgeSignInCatalogGaps'; GraphVersion='beta'; InputEventShape='GraphBetaEventTypes'
        Source='InMemorySnapshot'; CatalogCommit=$CatalogCommit; Since=$Start.ToString('o'); UntilExclusive=$End.ToString('o')
        SourceWindowCoverage='Unknown'; ActualAudience='UnknownFromSignInLogs'
    }

    # The collector combines the provider pages into one in-memory snapshot.
    $snapshotWindow = $Aggregate['Windows'][0]
    if ($snapshotWindow -isnot [Collections.IDictionary] -or $snapshotWindow.Count -ne 10 -or
        $snapshotWindow['Pages'] -isnot [long] -or $snapshotWindow['Pages'] -ne 1) {
        throw 'Invalid checkpoint snapshot window.'
    }
    Assert-CheckpointLabels $snapshotWindow @{Status='Complete'; Since=$Aggregate['Since']; UntilExclusive=$Aggregate['UntilExclusive']}
    $rowLimit = $Pages * 1000
    foreach ($field in @('UniqueEvents','DuplicateEvents','MalformedEvents','BoundaryEventsSkipped','UnusableAppIds','UnusableGraphResourceIds')) {
        $value = $snapshotWindow[$field]
        if ($value -isnot [long] -or $value -lt 0 -or $value -gt $rowLimit) { throw 'Invalid checkpoint event count.' }
    }
    $unique = $snapshotWindow['UniqueEvents']
    $duplicates = $snapshotWindow['DuplicateEvents']
    $available = @{
        AppId = $unique - $snapshotWindow['UnusableAppIds']
        GraphResourceId = $unique - $snapshotWindow['UnusableGraphResourceIds']
    }
    if ($snapshotWindow['MalformedEvents'] -ne 0 -or ($unique -eq 0 -and $duplicates -gt 0) -or
        $unique + $duplicates + $snapshotWindow['BoundaryEventsSkipped'] -gt $rowLimit -or
        $available.AppId -lt 0 -or $available.GraphResourceId -lt 0) { throw 'Inconsistent checkpoint event counts.' }

    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $culture = [Globalization.CultureInfo]::InvariantCulture
    foreach ($candidate in $Aggregate['Candidates']) {
        if ($candidate -isnot [Collections.IDictionary] -or $candidate.get_Count() -ne 7) {
            throw 'Invalid checkpoint candidate.'
        }
        $identifierKind = $candidate['IdentifierKind']
        $identifier = $candidate['Identifier']
        $id = [guid]::Empty
        $count = $candidate['Count']
        if ($identifierKind -isnot [string] -or $identifierKind -cnotin @('AppId','GraphResourceId') -or
            $identifier -isnot [string] -or -not [guid]::TryParseExact($identifier,'D',[ref]$id) -or
            $id -eq [guid]::Empty -or $id.ToString() -cne $identifier -or $known.Contains($identifier) -or
            -not $seen.Add("$identifierKind|${identifier}") -or
            $count -isnot [long] -or $count -lt 1 -or $count -gt $available[$identifierKind]) {
            throw 'Invalid checkpoint candidate identity or count.'
        }
        Assert-CheckpointLabels $candidate @{Disposition='Pending'}
        $available[$identifierKind] -= $count
        $eventCounts = $candidate['EventTypeCounts']
        if ($eventCounts -isnot [Collections.IDictionary] -or $eventCounts.Count -ne 1 -or
            $Kind -cne @($eventCounts.Keys)[0] -or $eventCounts[$Kind] -isnot [long] -or $eventCounts[$Kind] -ne $count) {
            throw 'Invalid checkpoint candidate event type or count.'
        }
        $first = $last = [DateTimeOffset]::MinValue
        if ($candidate['FirstObservedAt'] -isnot [string] -or $candidate['LastObservedAt'] -isnot [string] -or
            -not [DateTimeOffset]::TryParseExact($candidate['FirstObservedAt'],'o',$culture,0,[ref]$first) -or
            -not [DateTimeOffset]::TryParseExact($candidate['LastObservedAt'],'o',$culture,0,[ref]$last) -or
            $first.Offset -ne [TimeSpan]::Zero -or $last.Offset -ne [TimeSpan]::Zero -or
            $first -lt $Start -or $last -ge $End -or $first -gt $last -or ($count -eq 1 -and $first -ne $last)) {
            throw 'Invalid checkpoint candidate observation interval.'
        }
    }
}

Get-VerifiedContext
# Parse both catalog partitions before any Graph requests.
$aggregator = "$PSScriptRoot/Find-TokenForgeSignInCatalogGaps.ps1"
$known = & "$PSScriptRoot/Read-TokenForgePinnedCatalogAppIds.ps1" -CatalogRepository $CatalogRepository -CatalogCommit $CatalogCommit
$ledger = [Collections.Generic.List[object]]::new()
$paused = $false
foreach ($kind in ($EventType | Sort-Object -Unique)) {
    for ($start = $Since; $start -lt $Until; $start = $end) {
        # Align to UTC midnight/hour; the initial or terminal window can be shorter.
        $aligned = if ($WindowHours -eq 24) { $start.UtcDateTime.Date.AddDays(1) } else {
            $start.UtcDateTime.Date.AddHours($start.Hour + 1)
        }
        $end = [DateTimeOffset]::new($aligned)
        if ($end -gt $Until) { $end = $Until }
        $key = Get-CheckpointKey $kind $start $end
        $filename = "window-$key.json"
        $path = Join-Path $folder.FullName $filename
        $window = [ordered]@{ EventType=$kind; Since=$start.ToString('o'); UntilExclusive=$end.ToString('o');
            Status='Pending'; Pages=0; Requests=0; HttpStatus=$null; RetryAfterSeconds=$null; Receipt=$null }
        $ledger.Add($window)
        if (Test-Path -LiteralPath $path) {
            try {
                $data = Read-Checkpoint $path
                if ($data -isnot [Collections.IDictionary] -or $data.Count -ne 6 -or
                    $data['SchemaVersion'] -isnot [long] -or $data['SchemaVersion'] -ne 1 -or
                    $data['Pages'] -isnot [long] -or $data['Pages'] -lt 1 -or $data['Pages'] -gt 100) {
                    throw 'Invalid checkpoint envelope.'
                }
                Assert-CheckpointLabels $data @{Format='TokenForgeGraphSignInWindow'; Key=$key; EventType=$kind}
                Assert-CheckpointAggregate $data['Aggregate'] $kind $start $end $data['Pages']
                $window.Status = 'Resumed'
                $window.Pages = $data.Pages
                $window.Receipt = $filename
                continue
            } catch { $window.Status = 'InvalidCheckpoint'; $paused = $true; continue }
        }
        if ($paused) { continue }

        $filter = "createdDateTime ge $($start.UtcDateTime.ToString('o')) and createdDateTime le $($end.UtcDateTime.ToString('o')) and signInEventTypes/any(t: t eq '$kind')"
        $next = '/beta/auditLogs/signIns?$top=250&$filter=' + [uri]::EscapeDataString($filter)
        $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $rows = [Collections.Generic.List[object]]::new()
        do {
            if (-not $visited.Add($next)) { $window.Status = 'PaginationLoop'; break }
            if ($window.Pages -ge $MaxPagesPerWindow) { $window.Status = 'PageLimit'; break }
            $page = Request-SignInPage $next
            $window.Requests += $page.Attempts
            $window.HttpStatus = $page.HttpStatus
            $window.RetryAfterSeconds = $page.RetryAfterSeconds
            if ($page.Status -cne 'Page') { $window.Status = $page.Status; break }
            $payload = $page.Page
            if ($payload -isnot [Collections.IDictionary] -or $payload['value'] -isnot [array] -or $payload['value'].Count -gt 1000) {
                $window.Status = 'InvalidPage'; break
            }
            $window.Pages++
            foreach ($event in $payload['value']) {
                if ($event -isnot [Collections.IDictionary] -or $event['signInEventTypes'] -isnot [array] -or
                    $event['signInEventTypes'].Count -ne 1 -or $event['signInEventTypes'][0] -cne $kind) {
                    $window.Status = 'UnexpectedEventType'; break
                }
                $rows.Add(@{ id=$event['id']; appId=$event['appId']; resourceId=$event['resourceId'];
                    createdDateTime=$event['createdDateTime']; signInEventTypes=@($kind) })
            }
            if ($window.Status -ceq 'UnexpectedEventType') { break }
            if (-not $payload.Contains('@odata.nextLink')) { $window.Status = 'TerminalPage'; break }
            $next = Get-RelativeSignInLink $payload['@odata.nextLink']
            if (-not $next) { $window.Status = 'InvalidNextLink'; break }
        } while ($true)
        $page = $null; $payload = $null; $event = $null

        if ($window.Status -ceq 'TerminalPage') {
            try {
                $aggregate = & $aggregator -CatalogRepository $CatalogRepository -CatalogCommit $CatalogCommit `
                    -Since $start -Until $end -SnapshotRows ($rows.ToArray()) -MaxInMemoryRows ($MaxPagesPerWindow * 1000) -PreviewAllEventTypes | ConvertFrom-Json -AsHashtable -DateKind String
                if (-not $aggregate.ReplayComplete) { $window.Status = 'InvalidEvents' }
                else {
                    Save-Checkpoint $path ([ordered]@{ Format='TokenForgeGraphSignInWindow'; SchemaVersion=1; Key=$key;
                        EventType=$kind; Pages=$window.Pages; Aggregate=$aggregate })
                    $window.Status = 'Complete'
                    $window.Receipt = $filename
                }
            } catch { $window.Status = 'AggregateOrCheckpointFailure' }
        }
        $rows.Clear()
        if ($window.Status -cne 'Complete') { $paused = $true }
    }
}
$complete = @($ledger | Where-Object Status -NotIn @('Complete','Resumed')).Count -eq 0
[ordered]@{ Format='TokenForgeGraphSignInCollection'; SchemaVersion=1; GraphVersion='beta'; CatalogCommit=$CatalogCommit;
    Since=$Since.ToString('o'); UntilExclusive=$Until.ToString('o'); CollectionComplete=$complete;
    SourceWindowCoverage='Unknown'; TenantHistoryComplete=$false; ActualAudience='UnknownFromSignInLogs';
    SignInOutcome='NotInferred'; Windows=$ledger.ToArray() } | ConvertTo-Json -Depth 10
if (-not $complete) { exit 2 }
