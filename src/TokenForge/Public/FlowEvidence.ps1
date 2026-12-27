function Stop-TokenForgeFlowStorage {
    $errorRecord=[Management.Automation.ErrorRecord]::new(
        [InvalidOperationException]::new('Missing or inconsistent flow storage. Recovery required before resuming this cohort.'),
        'TokenForge.FlowStorageRecoveryRequired',[Management.Automation.ErrorCategory]::InvalidData,$null)
    throw $errorRecord
}

function Get-TokenForgeFlowBinding {
    param([string]$DatabasePath,[string]$CohortId,[string]$FlowPath,[switch]$Resume)
    # Keep the immutable two-field runner manifest and native recipe intact. A new
    # cohort has positive evidence that it has never initialized a flow plan.
    $path=Resolve-TokenForgeVaultPath "$DatabasePath.$CohortId.flow-state"
    $exists=Test-Path -LiteralPath $FlowPath -PathType Leaf
    if(-not (Test-Path -LiteralPath $path)){
        # A scopes-only restore cannot distinguish an old unstarted cohort from
        # one interrupted before its first client checkpoint. Never infer empty.
        if($Resume -and -not $exists -and (Test-Path -LiteralPath $DatabasePath -PathType Leaf)){Stop-TokenForgeFlowStorage}
        return
    }
    if((Get-Item -LiteralPath $path).Length -gt 256){Stop-TokenForgeFlowStorage}
    $binding=Get-Content -LiteralPath $path -Raw -ErrorAction Stop
    if($binding -ceq '"New"'){return}
    if(-not $exists -or $binding -cnotmatch '^"([a-f0-9]{64})"\z'){Stop-TokenForgeFlowStorage}
    $Matches[1]
}

function Invoke-TokenForgeStoreValidation {
    param([ValidateSet('flows','evidence')][string]$Domain,[string]$Path,[string]$NativeExecutablePath,
        [switch]$CheckSupport,[string]$BoundPlan,[string]$CohortId,[string]$ScopePath)
    if(!$NativeExecutablePath){$NativeExecutablePath=Join-Path $script:ModuleRoot $(if($IsWindows){'../../tokenforge.exe'}else{'../../tokenforge'})}
    if(-not(Test-Path -LiteralPath $NativeExecutablePath -PathType Leaf)){throw 'SQLite metadata requires the native TokenForge executable. Supply NativeExecutablePath or use a native package.'}
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.FileName=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($NativeExecutablePath)
    $start.ArgumentList.Add($Domain)
    $start.ArgumentList.Add('validate')
    if($CheckSupport){
        # Only the capability query can select the legacy path. Never retry a failed scan as an export.
        $start.ArgumentList.Add('--supported')
        try{$json=Invoke-TokenForgeNativeJsonProcess $start -Operation 'validation support' -MaximumStdoutBytes 4096}
        catch{
            if($_.Exception.Message -eq 'Native validation support operation failed; details suppressed.'){return $false}
            throw
        }
        $support=ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -ErrorAction Stop
        if($support.SchemaVersion -ne 1 -or ![object]::Equals($support.StreamingValidation,$true)){throw 'Invalid native validation capability.'}
        return $true
    }
    $start.ArgumentList.Add('--database')
    $start.ArgumentList.Add((Resolve-TokenForgeVaultPath $Path))
    if($BoundPlan){
        $start.ArgumentList.Add('--plan')
        $start.ArgumentList.Add($BoundPlan)
    }
    if($CohortId){
        $start.ArgumentList.Add('--cohort')
        $start.ArgumentList.Add($CohortId)
        $start.ArgumentList.Add('--scopes')
        $start.ArgumentList.Add((Resolve-TokenForgeVaultPath $ScopePath))
    }
    try{
        $json=Invoke-TokenForgeNativeJsonProcess $start -Operation 'validation' -MaximumStdoutBytes 4096
        $result=ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -Depth 5 -ErrorAction Stop
        if($result -isnot [Collections.IDictionary] -or $result.SchemaVersion -isnot [long] -or $result.SchemaVersion -ne 1 -or
            ![object]::Equals($result.Valid,$true) -or $result.RowCount -isnot [long] -or $result.RowCount -lt 0){throw 'Invalid validation summary.'}
        if($BoundPlan -and $result.PlanFound -isnot [bool]){throw 'Invalid binding summary.'}
        $result
    }catch{
        if($Domain -eq 'flows'){throw 'Flow evidence cannot be read; check private path, format, and frozen recipe. Details suppressed.'}
        throw 'Scope evidence cannot be read; check private path and format. Details suppressed.'
    }
}

function Get-TokenForgeFlowEvidence {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path,[string]$NativeExecutablePath,
        [ValidatePattern('^[a-f0-9]{64}$')][string]$PlanFingerprint,
        [ValidatePattern('^[a-f0-9]{64}$')][string]$TenantFingerprint,
        [ValidatePattern('^[a-f0-9]{64}$')][string]$PrincipalFingerprint,[switch]$Latest,[switch]$IncludeHistory)
    if([bool]$TenantFingerprint -ne [bool]$PrincipalFingerprint){throw 'Select both tenant and principal.'}
    $full=Resolve-TokenForgeVaultPath $Path -CreateDirectory
    if(-not(Test-Path -LiteralPath $full)){return @{Format='TokenForgeFlowEvidence';SchemaVersion=1;UpdatedAt=[DateTimeOffset]::UtcNow.ToString('o');Plans=@{};Attempts=@()}}
    try{
        if($full.EndsWith('.sqlite',[StringComparison]::OrdinalIgnoreCase)){
            $db=Invoke-TokenForgeNativeEvidence $full export -NativeExecutablePath $NativeExecutablePath -PlanFingerprint $PlanFingerprint -Latest:($Latest -or ([bool]$PlanFingerprint -and -not $IncludeHistory)) -TenantFingerprint $TenantFingerprint -PrincipalFingerprint $PrincipalFingerprint
        }else{
        if((Get-Item -LiteralPath $full).Length -gt 134217728){throw 'Oversized flow evidence.'}
        $json=Get-Content -LiteralPath $full -Raw
        [TokenForge.Core.FlowEvidencePolicy]::ValidateDocument($json)
        $db=$json|ConvertFrom-Json -AsHashtable -Depth 12
        }
        foreach($row in $db.Attempts){foreach($field in @('StartedAt','ObservedAt')){if($row[$field] -is [datetime]){$row[$field]=$row[$field].ToUniversalTime().ToString('o')}}}
        Assert-TokenForgeFlowDocument $db
        if(-not $full.EndsWith('.sqlite',[StringComparison]::OrdinalIgnoreCase)){
            $selected=@{};foreach($hash in $db.Plans.Keys){$plan=$db.Plans[$hash];if(($PlanFingerprint -and $hash -ne $PlanFingerprint) -or ($TenantFingerprint -and ($plan.TenantFingerprint -ne $TenantFingerprint -or $plan.PrincipalFingerprint -ne $PrincipalFingerprint))){continue};$selected[$hash]=$plan}
            $db.Plans=$selected;$db.Attempts=@($db.Attempts|Where-Object {$selected.ContainsKey($_.PlanFingerprint)})
            if($Latest -or ($PlanFingerprint -and -not $IncludeHistory)){$slots=@{};foreach($row in @($db.Attempts|Sort-Object ObservedAt)){$slots[$row.AttemptKey]=$row};$db.Attempts=@($slots.Values)}
        }
        $db
    }catch{throw 'Flow evidence cannot be read; check private path, format, size, and context. Details suppressed.'}
}
function Export-TokenForgeFlowEvidence {
    <# .SYNOPSIS
    Export successful anonymous flow capabilities without private namespaces, plan IDs, callbacks, or timestamps.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][string]$OutputPath,[string]$NativeExecutablePath,
        [ValidatePattern('^[a-f0-9]{64}$')][string]$TenantFingerprint,
        [ValidatePattern('^[a-f0-9]{64}$')][string]$PrincipalFingerprint,[switch]$Latest)
    $selection=@{};if($TenantFingerprint){$selection.TenantFingerprint=$TenantFingerprint};if($PrincipalFingerprint){$selection.PrincipalFingerprint=$PrincipalFingerprint}
    $db=Get-TokenForgeFlowEvidence $Path -NativeExecutablePath $NativeExecutablePath -Latest:$Latest @selection
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $rows=@(foreach($row in $db.Attempts){
        if($row.Outcome -ne 'Succeeded'){continue}
        Assert-TokenForgePublicScopes $row.ScpScopes
        $key=$row.ClientId+'|'+$row.ResourceId+'|'+$row.Protocol+'|'+[int]$row.Spa+'|'+(@($row.ScpScopes|Sort-Object -Unique -CaseSensitive) -join ' ')
        if(-not $seen.Add($key)){continue}
        [ordered]@{ClientId=$row.ClientId;ResourceId=$row.ResourceId;Protocol=$row.Protocol;Spa=$row.Spa;Scopes=@($row.ScpScopes|Sort-Object -Unique -CaseSensitive);SignatureValidated=$false;Evidence='AnonymousObservedFlowNotUniversalCapability'}
    })
    Save-TokenForgeDocument -Path $OutputPath -Document @{Format='TokenForgeAnonymousFlows';SchemaVersion=1;Observations=$rows;Disclaimer='Account/session/tenant-dependent observations, not universal support or consent.'}
}

function Import-TokenForgeFlowEvidence {
    <# .SYNOPSIS
    Import a strict legacy JSON flow document into a private SQLite flow store transactionally.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][string]$InputPath,[string]$NativeExecutablePath)
    if(-not $Path.EndsWith('.sqlite',[StringComparison]::OrdinalIgnoreCase)){throw 'Choose a .sqlite destination.'}
    $db=Get-TokenForgeFlowEvidence $InputPath -NativeExecutablePath $NativeExecutablePath
    Invoke-TokenForgeNativeEvidence $Path import -Document $db -NativeExecutablePath $NativeExecutablePath
}
