function Find-TokenForgeApplicationEvidence {
    <#
    .SYNOPSIS
    Search or look up application metadata in a local published catalog or evidence ledger.

    .DESCRIPTION
    Query a local published snapshot offline in PowerShell 7.6 or later.
    All snapshot operations require SnapshotPath, CatalogRevision, and
    NativeExecutablePath. Use Lookup with AppId to retrieve a single application
    by exact ID. Use AppIds for a batch or search with the available filters.

    Snapshot queries search the Verified partition by default. Search and exact
    lookup return Count and Applications. Batch lookup returns Results, whose
    entries each contain AppId and the corresponding exact lookup Result.
    A missing or excluded application yields Count 0 and an empty Applications array.
    Snapshot query failures are terminating errors.

    Date values in snapshot results are strings as published.
    VerificationEvidence.ObservedAtUtc describes the verification observation
    and can be date-only. MatchingEvidence.ObservedAtUtc comes from the
    matched metadata record's LastSeenAt.

    Use Path to query a local evidence ledger. ObservationPath adds anonymous
    scope exports as separate records. All requested scopes must occur in one
    row for one resource. Freshness describes the source date. Anonymous
    observations cannot establish consent for your account.

    .PARAMETER SnapshotPath
    Local directory containing applications.json, applications.non-verified.json,
    and applications.verified-evidence.json. All snapshot modes require all
    three files, including when searching only the Verified partition.

    .PARAMETER CatalogRevision
    Full 40-character hexadecimal revision of the snapshot. With no
    TrustedManifestPath, this value labels the result as supplied by the caller.

    .PARAMETER NativeExecutablePath
    Path to a separately obtained, trusted native TokenForge executable with
    published catalog support. Use an executable with catalog get-many for
    AppIds or catalog get-scope-many for ScopePairs.

    .PARAMETER TrustedManifestPath
    Path to a JSON manifest obtained from an independently trusted source.
    Use version 1 for ordinary catalog queries, version 2 for public scope
    exports, and version 3 for private scope audits. Keep it outside the
    snapshot's write boundary.
    The loader checks the expected revision and compares SHA-256 digests of the
    exact bytes of all three snapshot files before querying. ScopePairs
    requires this parameter. Ordinary queries without a manifest use a
    caller-supplied revision label.

    .PARAMETER Check
    Validate the snapshot and return partition counts, manifest validation and
    scope evidence status. Optionally supply one pinned scope evidence input.

    .PARAMETER Lookup
    Selects exact AppId lookup in the published snapshot. Use IncludeNonVerified
    to extend lookup to the NonVerified partition.

    .PARAMETER EvidenceSummary
    Include snapshot trust and evidence availability in exact lookup and scope pair results.

    .PARAMETER AppId
    Exact application ID as a GUID. Required for Lookup and optional as a
    filter in search and ledger modes.

    .PARAMETER AppIds
    Run 1 to 25 exact lookups in one native invocation. The result includes a
    Results array in request order. Duplicate IDs and empty lookups are
    preserved. Each entry contains AppId and the same Result as a single lookup.

    .PARAMETER ScopePairs
    Look up 1 to 25 exact scope evidence pairs in APP_GUID/RESOURCE_GUID form.
    Supply TrustedManifestPath with PublicScopeExportPath or PrivateScopeAuditPath.

    .PARAMETER PublicScopeExportPath
    Local public scope export pinned by a trusted version 2 manifest.

    .PARAMETER PrivateScopeAuditPath
    Local private scope audit pinned by a trusted version 3 manifest.

    .PARAMETER Name
    Case-insensitive substring filter. In snapshot search, the match applies to
    the name on an individual source claim. When combined with ResourceId or
    Scope, the grant must occur on that same claim.

    .PARAMETER ResourceId
    Exact resource ID as a GUID. In snapshot search, any requested scopes
    must match a grant for this resource.

    .PARAMETER Scope
    One or more case-sensitive scope names. All must occur on the same grant
    row for a single resource. Snapshot search accepts resource-qualified
    scope names such as api://synthetic/Lantern.Read.

    .PARAMETER TenancyEvidence
    Filters snapshot search on recorded owner tenancy evidence. Use
    owner-outside-target-tenant for true, owner-not-outside-target-tenant
    for false, or unknown for missing or null evidence.

    .PARAMETER IncludeNonVerified
    Includes the NonVerified partition alongside the Verified partition in
    snapshot search or lookup.

    .PARAMETER Projection
    Use Compact for candidate IDs, matched names, and verification evidence.
    Full preserves the matching claims and grants.

    .PARAMETER PageSize
    Return 1 to 100 applications per snapshot search. Count is the total number
    of matches. Pass NextOffset to continue with the same filters and projection.

    .PARAMETER Offset
    Start at a zero-based offset in the ordered matches. An offset by itself
    uses a page size of 25.

    .EXAMPLE
    $catalog = @{
        SnapshotPath = './Published snapshot'
        CatalogRevision = '0000000000000000000000000000000000000000'
        NativeExecutablePath = './Native package/tokenforge'
        TrustedManifestPath = './Trusted manifests/catalog.json'
    }
    Find-TokenForgeApplicationEvidence @catalog -Lookup -AppId 'abcdef00-0000-0000-0000-000000000001'

    Looks up a fictional application ID after checking the snapshot against a
    trusted manifest. Set the paths and revision to match your local files.

    .EXAMPLE
    $catalog = @{
        SnapshotPath = './Published snapshot'
        CatalogRevision = '0000000000000000000000000000000000000000'
        NativeExecutablePath = './Native package/tokenforge'
    }
    Find-TokenForgeApplicationEvidence @catalog -Name 'Synthetic App' -ResourceId '12345678-0000-0000-0000-000000000002' -Scope 'Read','Write'

    Searches for a fictional application name and two scopes on one grant for
    the given resource. Set the paths and revision to match your local files.
    #>
    [CmdletBinding(DefaultParameterSetName='Ledger')]
    param(
        [Parameter(Mandatory, Position=0, ParameterSetName='Ledger')][ValidateNotNullOrWhiteSpace()][string]$Path,
        [Parameter(Position=1, ParameterSetName='Ledger')][string[]]$ObservationPath=@(),
        [Parameter(Position=2, ParameterSetName='Ledger')]
        [Parameter(ParameterSetName='PublishedSearch')][string]$Name,
        [Parameter(Position=3, ParameterSetName='Ledger')]
        [Parameter(ParameterSetName='PublishedSearch')]
        [Parameter(Mandatory, ParameterSetName='PublishedLookup')][guid]$AppId=[guid]::Empty,
        [Parameter(Mandatory, ParameterSetName='PublishedBatch')][ValidateCount(1,25)][guid[]]$AppIds,
        [Parameter(Mandatory, ParameterSetName='PublishedScopeBatch')]
        [ValidateCount(1,25)][ValidatePattern('^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}/[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$')]
        [string[]]$ScopePairs,
        [Parameter(Position=4, ParameterSetName='Ledger')]
        [Parameter(ParameterSetName='PublishedSearch')][guid]$ResourceId=[guid]::Empty,
        [Parameter(Position=5, ParameterSetName='Ledger')]
        [Parameter(ParameterSetName='PublishedSearch')]
        [ValidateCount(1,64)][ValidatePattern('^[A-Za-z0-9_.:/-]{1,256}$')][string[]]$Scope,
        [Parameter(Position=6, ParameterSetName='Ledger')][ValidateRange(1,8760)][int]$MaxAgeHours=168,
        [Parameter(Position=7, ParameterSetName='Ledger')]
        [Parameter(Mandatory, ParameterSetName='PublishedCheck')]
        [Parameter(Mandatory, ParameterSetName='PublishedSearch')]
        [Parameter(Mandatory, ParameterSetName='PublishedBatch')]
        [Parameter(Mandatory, ParameterSetName='PublishedScopeBatch')]
        [Parameter(Mandatory, ParameterSetName='PublishedLookup')][ValidateNotNullOrWhiteSpace()][string]$NativeExecutablePath,
        [Parameter(Mandatory, ParameterSetName='PublishedCheck')]
        [Parameter(Mandatory, ParameterSetName='PublishedSearch')]
        [Parameter(Mandatory, ParameterSetName='PublishedBatch')]
        [Parameter(Mandatory, ParameterSetName='PublishedScopeBatch')]
        [Parameter(Mandatory, ParameterSetName='PublishedLookup')][ValidateNotNullOrWhiteSpace()][string]$SnapshotPath,
        [Parameter(Mandatory, ParameterSetName='PublishedCheck')]
        [Parameter(Mandatory, ParameterSetName='PublishedSearch')]
        [Parameter(Mandatory, ParameterSetName='PublishedBatch')]
        [Parameter(Mandatory, ParameterSetName='PublishedScopeBatch')]
        [Parameter(Mandatory, ParameterSetName='PublishedLookup')]
        [ValidatePattern('^[a-fA-F0-9]{40}$')][string]$CatalogRevision,
        [Parameter(ParameterSetName='PublishedSearch')]
        [Parameter(ParameterSetName='PublishedBatch')]
        [Parameter(Mandatory, ParameterSetName='PublishedScopeBatch')]
        [Parameter(ParameterSetName='PublishedLookup')]
        [Parameter(ParameterSetName='PublishedCheck')]
        [ValidateNotNullOrWhiteSpace()][string]$TrustedManifestPath,
        [Parameter(ParameterSetName='PublishedCheck')]
        [Parameter(ParameterSetName='PublishedScopeBatch')][ValidateNotNullOrWhiteSpace()][string]$PublicScopeExportPath,
        [Parameter(ParameterSetName='PublishedCheck')]
        [Parameter(ParameterSetName='PublishedScopeBatch')][ValidateNotNullOrWhiteSpace()][string]$PrivateScopeAuditPath,
        [Parameter(Mandatory, ParameterSetName='PublishedCheck')][switch]$Check,
        [Parameter(Mandatory, ParameterSetName='PublishedLookup')][switch]$Lookup,
        [Parameter(ParameterSetName='PublishedScopeBatch')]
        [Parameter(ParameterSetName='PublishedLookup')][switch]$EvidenceSummary,
        [Parameter(ParameterSetName='PublishedSearch')]
        [ValidateSet('owner-outside-target-tenant','owner-not-outside-target-tenant','unknown')][string]$TenancyEvidence,
        [Parameter(ParameterSetName='PublishedSearch')]
        [Parameter(ParameterSetName='PublishedBatch')]
        [Parameter(ParameterSetName='PublishedScopeBatch')]
        [Parameter(ParameterSetName='PublishedLookup')][switch]$IncludeNonVerified,
        [Parameter(ParameterSetName='PublishedSearch')][ValidateSet('Full','Compact')][string]$Projection = 'Full',
        [Parameter(ParameterSetName='PublishedSearch')][ValidateRange(1,100)][int]$PageSize,
        [Parameter(ParameterSetName='PublishedSearch')][ValidateRange(0,2147483647)][int]$Offset
    )

    if ($PSCmdlet.ParameterSetName -ne 'Ledger') {
        $operation = switch ($PSCmdlet.ParameterSetName) {
            PublishedCheck { 'check' }
            PublishedBatch { 'get-many' }
            PublishedScopeBatch { 'get-scope-many' }
            PublishedLookup { 'get' }
            default { 'search' }
        }
        $snapshot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SnapshotPath)
        $arguments = @('catalog', $operation, '--snapshot', $snapshot, '--revision', $CatalogRevision, '--json')
        if ($PSBoundParameters.ContainsKey('TrustedManifestPath')) {
            $manifest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TrustedManifestPath)
            $arguments += @('--trusted-manifest', $manifest)
        }
        if ($PSBoundParameters.ContainsKey('AppId')) { $arguments += @('--id', $AppId.ToString()) }
        foreach ($batchId in $AppIds) { $arguments += @('--id', $batchId.ToString()) }
        $hasScopeInput = $PublicScopeExportPath -or $PrivateScopeAuditPath
        if ($operation -eq 'get-scope-many' -or $hasScopeInput) {
            if (!$TrustedManifestPath) { throw 'Scope evidence requires TrustedManifestPath.' }
            if ([bool]$PublicScopeExportPath -eq [bool]$PrivateScopeAuditPath) {
                throw 'Supply exactly one public scope export or private scope audit.'
            }
            $option, $evidencePath = if ($PrivateScopeAuditPath) {
                '--private-scope-audit', $PrivateScopeAuditPath
            } else {
                '--public-scope-export', $PublicScopeExportPath
            }
            $arguments += @($option, $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($evidencePath))
            foreach ($pair in $ScopePairs) { $arguments += @('--pair', $pair) }
        }
        if ($PSBoundParameters.ContainsKey('ResourceId')) { $arguments += @('--resource', $ResourceId.ToString()) }
        if ($PSBoundParameters.ContainsKey('Name')) { $arguments += @('--name', $Name) }
        if ($TenancyEvidence) { $arguments += @('--tenancy-evidence', $TenancyEvidence.ToLowerInvariant()) }
        foreach ($item in $Scope) { $arguments += @('--scope', $item) }
        if ($IncludeNonVerified) { $arguments += '--include-non-verified' }
        if ($EvidenceSummary) { $arguments += '--evidence-summary' }
        if ($Projection -eq 'Compact') { $arguments += @('--projection', 'compact') }
        if ($PSBoundParameters.ContainsKey('PageSize')) { $arguments += @('--page-size', $PageSize.ToString([Globalization.CultureInfo]::InvariantCulture)) }
        if ($PSBoundParameters.ContainsKey('Offset')) {
            $arguments += @('--offset', $Offset.ToString([Globalization.CultureInfo]::InvariantCulture))
            if (!$PageSize) { $PageSize = 25 }
        }
        $expectedAppId = if ($PSBoundParameters.ContainsKey('AppId')) { $AppId.ToString() }
        return Invoke-TokenForgePublishedCatalog -NativeExecutablePath $NativeExecutablePath -ArgumentList $arguments `
            -CatalogRevision $CatalogRevision -PageSize $PageSize -Offset $Offset -Projection $Projection `
            -EvidenceSummary:$EvidenceSummary -ManifestExpected:($PSBoundParameters.ContainsKey('TrustedManifestPath')) `
            -Check:($operation -eq 'check') -ScopeEvidenceExpected:$hasScopeInput `
            -ExpectedAppId $expectedAppId -BatchAppIds $AppIds -BatchScopePairs $ScopePairs -PrivateScopeAuditExpected:([bool]$PrivateScopeAuditPath)
    }
    foreach ($filePath in $ObservationPath) {
        if ([string]::IsNullOrWhiteSpace($filePath)) { throw 'Supply a non-blank observation path.' }
    }
    if ($Scope -cmatch '[:/]') {
        throw 'Ledger scope names must match ^[A-Za-z0-9_.-]{1,256}$.'
    }
    # Validate the complete public ledger, including history, before selecting any rows.
    $catalog=Get-TokenForgeApplicationMetadata -Path $Path -PublicOnly -NativeExecutablePath $NativeExecutablePath
    # The legacy public reader permits absent/null scalar values. This lookup
    # requires evidence identity and dates even in excluded rows and history.
    $required={param($value,$fields)
        foreach($field in $fields){
            if(-not $value.Contains($field) -or $null -eq $value[$field]){throw 'Public evidence ledger has missing required fields. Details suppressed.'}
            if($field.EndsWith('At',[StringComparison]::Ordinal)){
                $stamp=[DateTimeOffset]::MinValue
                if($value[$field] -isnot [string] -or -not [TokenForge.Core.V0240.TimestampPolicy]::TryParse($value[$field],[ref]$stamp)){throw 'Public evidence ledger has an invalid timestamp. Details suppressed.'}
            }
        }
    }
    & $required $catalog @('CreatedAt','UpdatedAt')
    foreach($app in $catalog.Applications.Values){
        & $required $app @('FirstSeenAt','LastSeenAt')
        foreach($record in $app.Records.Values){
            & $required $record @('FirstSeenAt','LastSeenAt','CurrentVersionFirstSeenAt','ContentSha256','PresentInLatestRun')
            foreach($version in $record.PreviousVersions){& $required $version @('FirstSeenAt','LastSeenAt','ContentSha256')}
            foreach($payload in @($record)+@($record.PreviousVersions)){
                if($payload.Attributes.Contains('Grants')){foreach($grant in $payload.Attributes.Grants){
                    & $required $grant @('ResourceId')
                    $resource=[guid]::Empty
                    if($grant.ResourceId -isnot [string] -or -not [guid]::TryParse($grant.ResourceId,[ref]$resource) -or $resource -eq [guid]::Empty){throw 'Public evidence ledger has an invalid resource identity. Details suppressed.'}
                }}
            }
        }
    }
    foreach($origin in $catalog.Origins.Values){& $required $origin @('LastObservedAt','LastRunId')}
    foreach($run in $catalog.Runs){& $required $run @('ObservedAt','RecordedAt')}
    $rows=[Collections.Generic.List[object]]::new()
    $names=@{}
    foreach($app in $catalog.Applications.Values){
        foreach($record in $app.Records.Values){
            $attributes=$record.Attributes
            $nameValue=if($attributes.Contains('Name')){[string]$attributes.Name}else{''}
            $names[$app.AppId]=$nameValue
            $common=@{
                AppId=$app.AppId;Name=$nameValue;ObservedAt=$record.LastSeenAt
                PresentInLatestRun=$record.PresentInLatestRun;Sources=@($record.Sources)
                ContentSha256=$record.ContentSha256
                SourceClaims=if($attributes.Contains('SourceClaims')){@($attributes.SourceClaims)}else{@()}
                MetadataConflicts=if($attributes.Contains('MetadataConflicts')){@($attributes.MetadataConflicts)}else{@()}
            }
            $row=$common.Clone();$row.ResourceId=$null;$row.Scopes=@();$row.EvidenceType='PublishedApplicationMetadata'
            $rows.Add([pscustomobject]$row)
            if($attributes.Contains('Grants')){foreach($grant in $attributes.Grants){
                $row=$common.Clone();$row.ResourceId=$grant.ResourceId;$row.Scopes=@($grant.Scopes);$row.EvidenceType='PublishedScopeHint'
                $rows.Add([pscustomobject]$row)
            }}
        }
    }
    foreach($filePath in $ObservationPath){
        try{
            $file=Get-Item -LiteralPath $filePath -ErrorAction Stop
            if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 67108864){throw 'Invalid public export file.'}
            for($part=$file.Directory;$null -ne $part;$part=$part.Parent){
                if($part.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked public export directory.'}
            }
            $stream=[IO.FileStream]::new($file.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            try{
                if($stream.Length -gt 67108864){throw 'Invalid public export size.'}
                $bytes=[byte[]]::new([int]$stream.Length);$stream.ReadExactly($bytes,0,$bytes.Length)
                if($stream.ReadByte() -ne -1){throw 'Public export changed during reading.'}
                $offset=if($bytes.Length -ge 3 -and $bytes[0] -eq 239 -and $bytes[1] -eq 187 -and $bytes[2] -eq 191){3}else{0}
                $json=[Text.UTF8Encoding]::new($false,$true).GetString($bytes,$offset,$bytes.Length-$offset)
            }finally{$stream.Dispose()}
            $document=[TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson($json)
            if(@($document.Keys|Where-Object {$_ -cnotin @('SchemaVersion','Observations','Disclaimer')}).Count -or ($document.SchemaVersion -isnot [int] -and $document.SchemaVersion -isnot [long]) -or $document.SchemaVersion -ne 1 -or $document.Observations -isnot [array]){throw 'Invalid public export.'}
            if($document.Contains('Disclaimer') -and $document.Disclaimer -isnot [string]){throw 'Invalid public disclaimer.'}
            $hash=Get-TokenForgeFingerprint -Value $json
            foreach($observation in $document.Observations){
                if($observation -isnot [Collections.IDictionary] -or @($observation.Keys|Where-Object {$_ -cnotin @('ClientId','ResourceId','ObservedAt','Scopes','Evidence','SignatureValidated')}).Count){throw 'Unexpected public observation fields.'}
                foreach($field in @('ClientId','ResourceId')){
                    $id=[guid]::Empty
                    if(-not [guid]::TryParse([string]$observation[$field],[ref]$id) -or $id -eq [guid]::Empty -or $observation[$field] -cne $id.ToString()){throw 'Invalid public identifier.'}
                }
                $date=[DateTimeOffset]::MinValue
                if(-not [TokenForge.Core.V0240.TimestampPolicy]::TryParse($observation.ObservedAt,[ref]$date) -or $observation.Evidence -cne 'AnonymousTenantTokenObservation' -or $observation.SignatureValidated -isnot [bool] -or $observation.SignatureValidated -or $observation.Scopes -isnot [array] -or @($observation.Scopes|Where-Object {$_ -isnot [string] -or $_ -cnotmatch '^[A-Za-z0-9_.-]{1,256}$'}).Count){throw 'Invalid public observation evidence.'}
                $rows.Add([pscustomobject]@{
                    AppId=$observation.ClientId;Name=$names[$observation.ClientId];ResourceId=$observation.ResourceId
                    Scopes=@($observation.Scopes);EvidenceType='AnonymousTenantTokenObservation'
                    ObservedAt=$date.ToUniversalTime().ToString('o');PresentInLatestRun=$null
                    Sources=@([pscustomobject]@{Name='PublicScopeExport';Location=$file.FullName;Evidence=$observation.Evidence})
                    ContentSha256=$hash;SourceClaims=@();MetadataConflicts=@()
                })
            }
        }catch{throw 'Public scope export cannot be read; check format, size, and file access. Details suppressed.'}
    }
    $now=[DateTimeOffset]::UtcNow
    foreach($row in $rows|Sort-Object AppId,EvidenceType,ResourceId,ObservedAt){
        if($PSBoundParameters.ContainsKey('AppId') -and $row.AppId -ne $AppId.ToString()){continue}
        if($Name -and ([string]$row.Name).IndexOf($Name,[StringComparison]::OrdinalIgnoreCase) -lt 0){continue}
        if($PSBoundParameters.ContainsKey('ResourceId') -and $row.ResourceId -ne $ResourceId.ToString()){continue}
        if($Scope -and @($Scope|Where-Object {$row.Scopes -cnotcontains $_}).Count){continue}
        $date=[TokenForge.Core.V0240.TimestampPolicy]::Parse($row.ObservedAt)
        $freshness=if($date -gt $now.AddMinutes(5)){'FutureDated'}elseif($date -lt $now.AddHours(-$MaxAgeHours)){'Stale'}else{'Fresh'}
        $row|Add-Member -NotePropertyName Freshness -NotePropertyValue $freshness
        $row|Add-Member -NotePropertyName Disclaimer -NotePropertyValue 'Metadata and anonymous observations do not guarantee consent, token acquisition, or API access for your account.'
        $row
    }
}
