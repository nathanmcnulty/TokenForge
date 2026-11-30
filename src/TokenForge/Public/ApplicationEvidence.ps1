function Find-TokenForgeApplicationEvidence {
    <#
    .SYNOPSIS
    Search public application metadata and optional anonymous scope exports without authentication.
    .DESCRIPTION
    Returns separate ledger and observation records without combining their scopes. All requested scopes
    must occur in one row for one resource (case-sensitive). Freshness describes the source date,
    not current token availability. Anonymous observations cannot establish consent for your account.
    With SnapshotPath, query a local published snapshot via a separately supplied trusted
    native TokenForge executable. Use Lookup with AppId for exact lookup. This mode returns
    one catalog result envelope with Count and Applications, including for empty results.
    Supply TrustedManifestPath from an independently trusted source to verify the revision
    and all three files before querying.
    #>
    [CmdletBinding(DefaultParameterSetName='Ledger')]
    param(
        [Parameter(Mandatory, Position=0, ParameterSetName='Ledger')][string]$Path,
        [Parameter(Position=1, ParameterSetName='Ledger')][string[]]$ObservationPath=@(),
        [Parameter(Position=2, ParameterSetName='Ledger')]
        [Parameter(ParameterSetName='PublishedSearch')][string]$Name,
        [Parameter(Position=3, ParameterSetName='Ledger')]
        [Parameter(ParameterSetName='PublishedSearch')]
        [Parameter(Mandatory, ParameterSetName='PublishedLookup')][guid]$AppId=[guid]::Empty,
        [Parameter(Position=4, ParameterSetName='Ledger')]
        [Parameter(ParameterSetName='PublishedSearch')][guid]$ResourceId=[guid]::Empty,
        [Parameter(Position=5, ParameterSetName='Ledger')]
        [Parameter(ParameterSetName='PublishedSearch')]
        [ValidateCount(1,64)][ValidatePattern('^[A-Za-z0-9_.-]{1,256}$')][string[]]$Scope,
        [Parameter(Position=6, ParameterSetName='Ledger')][ValidateRange(1,8760)][int]$MaxAgeHours=168,
        [Parameter(Position=7, ParameterSetName='Ledger')]
        [Parameter(Mandatory, ParameterSetName='PublishedSearch')]
        [Parameter(Mandatory, ParameterSetName='PublishedLookup')][string]$NativeExecutablePath,
        [Parameter(Mandatory, ParameterSetName='PublishedSearch')]
        [Parameter(Mandatory, ParameterSetName='PublishedLookup')][string]$SnapshotPath,
        [Parameter(Mandatory, ParameterSetName='PublishedSearch')]
        [Parameter(Mandatory, ParameterSetName='PublishedLookup')]
        [ValidatePattern('^[a-fA-F0-9]{40}$')][string]$CatalogRevision,
        [Parameter(ParameterSetName='PublishedSearch')]
        [Parameter(ParameterSetName='PublishedLookup')]
        [ValidateNotNullOrEmpty()][string]$TrustedManifestPath,
        [Parameter(Mandatory, ParameterSetName='PublishedLookup')][switch]$Lookup,
        [Parameter(ParameterSetName='PublishedSearch')]
        [ValidateSet('owner-outside-target-tenant','owner-not-outside-target-tenant','unknown')][string]$TenancyEvidence,
        [Parameter(ParameterSetName='PublishedSearch')]
        [Parameter(ParameterSetName='PublishedLookup')][switch]$IncludeNonVerified
    )

    if ($PSCmdlet.ParameterSetName -ne 'Ledger') {
        $operation = if ($Lookup) { 'get' } else { 'search' }
        $snapshot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SnapshotPath)
        $arguments = @('catalog', $operation, '--snapshot', $snapshot, '--revision', $CatalogRevision, '--json')
        if ($PSBoundParameters.ContainsKey('TrustedManifestPath')) {
            $manifest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TrustedManifestPath)
            $arguments += @('--trusted-manifest', $manifest)
        }
        if ($PSBoundParameters.ContainsKey('AppId')) { $arguments += @('--id', $AppId.ToString()) }
        if ($PSBoundParameters.ContainsKey('ResourceId')) { $arguments += @('--resource', $ResourceId.ToString()) }
        if ($PSBoundParameters.ContainsKey('Name')) { $arguments += @('--name', $Name) }
        if ($TenancyEvidence) { $arguments += @('--tenancy-evidence', $TenancyEvidence.ToLowerInvariant()) }
        foreach ($item in $Scope) { $arguments += @('--scope', $item) }
        if ($IncludeNonVerified) { $arguments += '--include-non-verified' }
        return Invoke-TokenForgePublishedCatalog -NativeExecutablePath $NativeExecutablePath -ArgumentList $arguments -CatalogRevision $CatalogRevision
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
        if($AppId -ne [guid]::Empty -and $row.AppId -ne $AppId.ToString()){continue}
        if($Name -and ([string]$row.Name).IndexOf($Name,[StringComparison]::OrdinalIgnoreCase) -lt 0){continue}
        if($ResourceId -ne [guid]::Empty -and $row.ResourceId -ne $ResourceId.ToString()){continue}
        if($Scope -and @($Scope|Where-Object {$row.Scopes -cnotcontains $_}).Count){continue}
        $date=[TokenForge.Core.V0240.TimestampPolicy]::Parse($row.ObservedAt)
        $freshness=if($date -gt $now.AddMinutes(5)){'FutureDated'}elseif($date -lt $now.AddHours(-$MaxAgeHours)){'Stale'}else{'Fresh'}
        $row|Add-Member -NotePropertyName Freshness -NotePropertyValue $freshness
        $row|Add-Member -NotePropertyName Disclaimer -NotePropertyValue 'Metadata and anonymous observations do not guarantee consent, token acquisition, or API access for your account.'
        $row
    }
}
