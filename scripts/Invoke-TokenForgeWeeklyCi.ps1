#Requires -Version 7.6
[CmdletBinding()]
param(
 [Parameter(Mandatory)][ValidateSet('Prepare','Publish')][string]$Action,
 [Parameter(Mandatory)][string]$DataPath,[Parameter(Mandatory)][string]$BundlePath,
 [ValidateRange(1,4)][int]$Workers=4,[ValidateSet('Auto','Shallow','Deep')][string]$Mode='Auto',
 [ValidateRange(1,100)][int]$DeepMaxApplications=100,
 [guid[]]$AppId,[switch]$RetryExhausted,[switch]$ValidationOnly
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'TokenForgeCiState.ps1')
. (Join-Path $PSScriptRoot 'TokenForgeCiEvidenceQueue.ps1')
Import-Module (Join-Path $PSScriptRoot '../src/TokenForge/TokenForge.psd1') -Force
function Save-CiJson($Value,[string]$Path){Save-TfCiAtomicJson $Value $Path}

# Serialize local readers and writers of weekly data, including across modes
# because their scope chunks share a directory.
$DataPath=[IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($DataPath))
$mutexKey=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($DataPath)))
$mutex=[Threading.Mutex]::new($false, 'TokenForgeWeekly-'+$mutexKey)
$locked=$false
try {
try{$locked=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$locked=$true}
if(-not $locked){throw 'Another weekly operation is using this data directory.'}
$snapshot=$null
if($ValidationOnly){
 if($Mode -cne 'Deep'){throw 'Isolated validation requires Deep mode.'}
 if($Action -eq 'Prepare'){
  if(-not $AppId -or $AppId.Count -gt 4){throw 'Choose one to four explicit published validation IDs.'}
  if($Workers -lt [Math]::Ceiling(@($AppId|Sort-Object -Unique).Count/2)){throw 'Validation requires enough workers for every two-app chunk.'}
  if(Test-Path -LiteralPath $DataPath){if(@(Get-ChildItem -LiteralPath $DataPath -File -Filter 'weekly-*.json').Count){throw 'Validation requires an isolated directory without weekly state.'}}
  $DeepMaxApplications=4
 }
}
if($Action -eq 'Prepare'){$null=New-Item -ItemType Directory $DataPath,$BundlePath,(Join-Path $DataPath reports) -Force}
Assert-TfCiPublicData $DataPath
if($Action -eq 'Publish'){
 $state=[TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson((Get-Content -LiteralPath (Join-Path $BundlePath state.json) -Raw));Assert-TfCiState $state
 if($Mode -eq 'Auto'){$Mode=$state.Recipe.Mode}
}
if($Mode -eq 'Auto'){
 $shallowPath=Join-Path $DataPath weekly-shallow.json
 $shallow=if(Test-Path $shallowPath){[TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson((Get-Content $shallowPath -Raw))}else{$null}
 $Mode=if($shallow -and $shallow.Recipe.Week -eq (Get-TfCiWeek) -and (Get-TfCiReport $shallow).Complete){'Deep'}else{'Shallow'}
}
if($AppId -and $Mode -ne 'Deep'){throw 'Targeted IDs are available only for Deep; weekly shallow coverage must include the full public catalog.'}
$statePath=Join-Path $DataPath ('weekly-'+$Mode.ToLowerInvariant()+'.json')
if($Action -eq 'Prepare'){
 $metadata=Join-Path $DataPath applications.json
 if(Test-Path $metadata){$null=Get-TokenForgeApplicationMetadata $metadata -PublicOnly}
 $discovery=Update-TokenForgeDiscovery -Path (Join-Path $BundlePath discovery.json) -MetadataPath $metadata
 $null=Get-TokenForgeApplicationMetadata $metadata -PublicOnly
 $state=if(Test-Path $statePath){[TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson((Get-Content $statePath -Raw))}else{$null}
 if($state){Assert-TfCiState $state}
 # History records public selection, not issuance or completed assessment.
 $history=@{}
 if($Mode -eq 'Deep' -and $state){
  if($state.Contains('DeepSelectionHistory')){foreach($id in $state.DeepSelectionHistory.Keys){$history[$id]=$state.DeepSelectionHistory[$id]}}
  foreach($id in $state.Recipe.AppIds){$history[$id]=$state.Recipe.Week}
 }
 if(-not $state -or $state.Recipe.Week -ne (Get-TfCiWeek)){
  if($state){$archive=Join-Path $DataPath reports;$null=New-Item -ItemType Directory $archive -Force;Save-CiJson (Get-TfCiReport $state) (Join-Path $archive ($state.Recipe.Week+'-'+$Mode.ToLowerInvariant()+'.json'))}
  # Freeze only public discovery, never eligible tenant membership.
  $public=[TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson((ConvertTo-Json -InputObject $discovery -Depth 100))
  $options=@{};if($AppId){$options.AppId=@($AppId|ForEach-Object ToString)}
  if($Mode -eq 'Deep'){
   $options.ChunkSize=if($ValidationOnly){2}else{25}
   $options.ResourceId=@('00000003-0000-0000-c000-000000000000','797f4846-ba00-4fd7-ba43-dac1f8f63013')
   if($AppId -and $AppId.Count -gt $DeepMaxApplications){throw 'Deep selection exceeds its independent weekly budget.'}
   if(-not $AppId){
    $queue=Get-TfCiEvidenceQueue -Discovery $public -PreviousState $state -MaxApplications $DeepMaxApplications
    Save-CiJson $queue (Join-Path $BundlePath evidence-queue.json)
    $options.AppId=@($queue.Items|ForEach-Object AppId)
    if($queue.CandidateCount -gt 0 -and $queue.PendingCount -eq 0){
     $priorSelection=if($state -and $state.Contains('EvidenceSelectionSha256')){Read-TfCiEvidenceSelection $state $DataPath}else{$null}
     Save-CiJson (Get-TfCiFreshnessStatus -Discovery $discovery -State $state -Selection $priorSelection -SourceCollectionConfirmed) (Join-Path $BundlePath freshness-status.json)
     # No new recipe is needed. Do not reuse an old bundle request or imply
     # that a previous week's coverage constitutes a current frozen recipe.
     foreach($name in @('state.json','request.json','selection-deep.json')){$path=Join-Path $BundlePath $name;if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force}}
     if($env:GITHUB_OUTPUT){Add-Content $env:GITHUB_OUTPUT 'matrix={"include":[]}';Add-Content $env:GITHUB_OUTPUT 'mode=Deep';Add-Content $env:GITHUB_OUTPUT 'has_work=False';Add-Content $env:GITHUB_OUTPUT 'has_plan=False'}
     return $queue
    }
   }
  }
  if($Mode -eq 'Deep' -and (-not $options.AppId.Count -or $options.AppId.Count -gt $DeepMaxApplications)){throw 'No bounded deep selection is available; inspect public callback hints.'}
  $state=New-TfCiState $public -Mode $Mode @options
  if($Mode -eq 'Deep' -and -not $AppId){
   $snapshot=[ordered]@{SchemaVersion=1;PlanId=$state.PlanId;SelectedAppIds=$state.Recipe.AppIds;Queue=$queue}
   $snapshot=[TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson((ConvertTo-Json -InputObject $snapshot -Depth 100))
   $state.EvidenceSelectionSha256=Get-TfCiHash $snapshot
   Assert-TfCiEvidenceSelection $state ([TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson((ConvertTo-Json -InputObject $snapshot -Depth 100)))
   # Selection is committed with the bound state below; never replace an old sidecar first.
  }elseif($Mode -eq 'Deep'){
   $snapshot=$null
  }
 }elseif($AppId){throw 'An existing weekly recipe cannot change membership.'}
 if($Mode -eq 'Deep'){
  $published=@($state.Recipe.Discovery.Applications|ForEach-Object AppId)
  foreach($id in @($history.Keys)){if($id -cnotin $published){$history.Remove($id)}}
  foreach($id in $state.Recipe.AppIds){$history[$id]=$state.Recipe.Week}
  $state.DeepSelectionHistory=$history
  Assert-TfCiState $state
 }
 if($state.Contains('EvidenceSelectionSha256')){
  $snapshot=if($null -ne $snapshot -and $snapshot.PlanId -ceq $state.PlanId){$snapshot}else{Read-TfCiEvidenceSelection $state $DataPath}
  Assert-TfCiEvidenceSelection $state $snapshot
  Save-CiJson $snapshot.Queue (Join-Path $BundlePath evidence-queue.json)
  Save-CiJson $snapshot (Join-Path $BundlePath selection-deep.json)
 }
 $selection=@(Get-TfCiWork $state -Workers $(if($Mode -eq 'Deep'){[Math]::Min(2,$Workers)}else{$Workers}) -MaxAttempts $(if($RetryExhausted){10}else{3}))
 Save-TfCiEvidenceState $state $statePath $(if($state.Contains('EvidenceSelectionSha256')){$snapshot}else{$null})
 Save-CiJson $state (Join-Path $BundlePath state.json)
 Save-CiJson (Get-TfCiFreshnessStatus -Discovery $discovery -State $state -Selection $(if($state.Contains('EvidenceSelectionSha256')){$snapshot}else{$null}) -SourceCollectionConfirmed) (Join-Path $BundlePath freshness-status.json)
 $base=git -C $DataPath rev-parse HEAD 2>$null;if($LASTEXITCODE -ne 0){throw 'Weekly CI requires an initialized data branch.'}
 $request=[ordered]@{SchemaVersion=1;PlanId=$state.PlanId;Mode=$Mode;Indices=$selection;BaseCommit=[string]$base}
 if($ValidationOnly){$request.SchemaVersion=2;$request.ValidationOnly=$true}
 Save-CiJson $request (Join-Path $BundlePath request.json)
 $report=Get-TfCiReport $state
 Save-CiJson $report (Join-Path $DataPath ('coverage-'+$Mode.ToLowerInvariant()+'.json'))
 $matrix=@{include=@($selection|ForEach-Object {@{index=$_;plan=$state.PlanId}})}|ConvertTo-Json -Compress
 if($env:GITHUB_OUTPUT){Add-Content $env:GITHUB_OUTPUT "matrix=$matrix";Add-Content $env:GITHUB_OUTPUT "mode=$Mode";Add-Content $env:GITHUB_OUTPUT "has_work=$([bool]$selection.Count)";Add-Content $env:GITHUB_OUTPUT 'has_plan=True'}
 $report
}else{
 $null=Get-TokenForgeApplicationMetadata (Join-Path $DataPath applications.json) -PublicOnly
 $current=[TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson((Get-Content $statePath -Raw));Assert-TfCiState $current
 $baseHash=Get-TfCiHash $state
 $currentHash=Get-TfCiHash $current
 if($state.Contains('EvidenceSelectionSha256')){
  $null=Read-TfCiEvidenceSelection $state $BundlePath
 }
 $request=Get-Content (Join-Path $BundlePath request.json) -Raw|ConvertFrom-Json -AsHashtable
 $requestFields=@('SchemaVersion','PlanId','Mode','Indices','BaseCommit');if($ValidationOnly){$requestFields+='ValidationOnly'}
 Assert-TfCiKeys $request $requestFields
 if($ValidationOnly){
  if($request.SchemaVersion -ne 2 -or $request.ValidationOnly -isnot [bool] -or -not $request.ValidationOnly -or $state.SchemaVersion -ne 2 -or $state.Recipe.Mode -cne 'Deep' -or $state.Recipe.AppIds.Count -gt 4 -or $state.Recipe.ChunkSize -ne 2 -or @(Get-TfCiResources $state).Count -ne 2){throw 'Invalid isolated validation recipe.'}
 }

 if($request.BaseCommit -notmatch '^[a-f0-9]{40}$'){throw 'Invalid data parent.'}
 if($request.SchemaVersion -ne $(if($ValidationOnly){2}else{1}) -or $request.PlanId -cne $state.PlanId -or $request.Mode -cne $Mode -or $state.Recipe.Mode -cne $Mode -or $request.Indices -isnot [array] -or @($request.Indices|Sort-Object -Unique).Count -ne $request.Indices.Count -or $request.Indices.Count -gt 4){throw 'Invalid publication request.'}
 foreach($index in $request.Indices){
  if(($index -isnot [int] -and $index -isnot [long]) -or $index -lt 0 -or $index -ge $state.Batches.Count){throw 'Invalid publication partition index.'}
 }
 if($request.Indices.Count){
  $limit=if($Mode -eq 'Deep'){2}else{4}
  $scheduled=@(Get-TfCiWork $state -Workers ([Math]::Min($limit,$request.Indices.Count)) -MaxAttempts 10)
  if(($request.Indices -join ',') -cne ($scheduled -join ',')){throw 'Invalid publication partition selection.'}
 }elseif(@(Get-TfCiWork $state -Workers 1).Count){throw 'Publication request omitted pending work.'}
 $allowed=@('receipt.json','scopes.json')
 $scopeWrites=[ordered]@{}
 foreach($index in $request.Indices){
  $members=@(Get-TfCiMembers $state $index)
  $result=Join-Path $BundlePath ('result-'+$index)
  if(Test-Path -LiteralPath $result){
   $entry=Get-Item -LiteralPath $result -Force
   if(-not $entry.PSIsContainer -or $entry.LinkType){throw 'Invalid worker output directory.'}
   foreach($file in Get-ChildItem -LiteralPath $result -Force){if($file.PSIsContainer -or $file.Name -cnotin $allowed -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unexpected worker output.'}}
  }
  $receiptPath=Join-Path $result receipt.json
  if(Test-Path -LiteralPath $receiptPath){
   $receipt=Get-Content -LiteralPath $receiptPath -Raw|ConvertFrom-Json -AsHashtable -DateKind String
  }else{
   # Reconstruct a missing worker's failure on replay, including older checkpoints.
   $attempt=$state.Batches[$index].Attempts+1
   $observedAt=$state.Recipe.CreatedAt
   if($current.PlanId -ceq $state.PlanId){
    $batch=$current.Batches[$index]
    if($batch.Status -eq 'Failed' -and $batch.Attempts -eq $attempt){$observedAt=$batch.ObservedAt}
   }
   $receipt=[ordered]@{SchemaVersion=$state.SchemaVersion;PlanId=$state.PlanId;Index=$index;Attempt=$attempt;Status='Failed';Assessed=0;Successful=0;DurationSeconds=0;ObservedAt=$observedAt}
   if($state.SchemaVersion -eq 2){$receipt.AssessedPairs=0;$receipt.SuccessfulPairs=0}
  }
  if($receipt -is [Collections.IDictionary] -and $receipt.Contains('Index') -and (($receipt.Index -isnot [int] -and $receipt.Index -isnot [long]) -or $receipt.Index -ne $index)){throw 'Wrong worker partition.'}
  Merge-TfCiReceipt $state $receipt
  $source=Join-Path $result scopes.json
  if(Test-Path -LiteralPath $source){
   $export=Get-Content -LiteralPath $source -Raw|ConvertFrom-Json -AsHashtable -DateKind String
   Assert-TfCiScopeExport $export
   $resources=@(Get-TfCiResources $state);$seenPairs=@{}
   foreach($row in $export.Observations){
    if($row.ClientId -notin $members -or $row.ResourceId -cnotin $resources){throw 'Private or foreign anonymous observation.'}
    $pair=$row.ClientId+'/'+$row.ResourceId;if($seenPairs.ContainsKey($pair)){throw 'Duplicate anonymous worker pair.'};$seenPairs[$pair]=$true
    $observed=[TokenForge.Core.V0240.TimestampPolicy]::Parse($row.ObservedAt)
    if($observed -lt [TokenForge.Core.V0240.TimestampPolicy]::Parse($state.Recipe.CreatedAt) -or $observed -gt [DateTimeOffset]::UtcNow.AddMinutes(5)){throw 'Stale or future worker observation.'}
   }
  }elseif($receipt.Status -eq 'Complete'){throw 'Complete worker omitted its scope export.'}
  if($receipt.Status -eq 'Complete'){
   if(@($export.Observations|ForEach-Object ClientId|Sort-Object -Unique).Count -ne $receipt.Successful){throw 'Success receipt does not match export.'}
   if($state.SchemaVersion -eq 2 -and $export.Observations.Count -ne $receipt.SuccessfulPairs){throw 'Pair success receipt does not match export.'}
   $destination=Join-Path $DataPath ('scopes/chunk-{0:D4}.json' -f $index)
   # Preserve prior successful evidence, including IDs that moved between weekly chunks.
   $prior=if(Test-Path -LiteralPath $destination){Get-Content -LiteralPath $destination -Raw|ConvertFrom-Json -AsHashtable -DateKind String}else{$null}
   $priorRows=@();if($prior){$priorRows=$prior.Observations}
   $latest=@{}
   foreach($row in @($priorRows+@($export.Observations)|Sort-Object -Stable {([DateTimeOffset]$_.ObservedAt)})){
    $latest[$row.ClientId+'/'+$row.ResourceId]=$row
   }
   $export.Observations=@($latest.Values|Sort-Object ClientId,ResourceId)
   if(-not $prior -or (Get-TfCiHash $prior) -cne (Get-TfCiHash $export)){$scopeWrites[$destination]=$export}
  }
 }
 # A replay may see the exact state produced by this bundle, but never a
 # different checkpoint. The frozen selection was already validated in both trees.
 $targetHash=Get-TfCiHash $state
 if($currentHash -cne $baseHash){
  if($currentHash -cne $targetHash -or $scopeWrites.Count){throw 'Publisher state changed after planning.'}
 }
 $coveragePath=Join-Path $DataPath ('coverage-'+$Mode.ToLowerInvariant()+'.json')
 if(Test-Path -LiteralPath $coveragePath -PathType Container){throw 'Invalid coverage destination.'}
 $priorReport=if(Test-Path -LiteralPath $coveragePath){Get-Content -LiteralPath $coveragePath -Raw|ConvertFrom-Json -AsHashtable}
 $report=if($priorReport){Get-TfCiReport $state -Now ([TokenForge.Core.V0240.TimestampPolicy]::Parse($priorReport.GeneratedAt))}
 $writeReport=-not $priorReport -or (Get-TfCiHash $priorReport) -cne (Get-TfCiHash $report)
 if($writeReport){$report=Get-TfCiReport $state}
 Assert-TfCiReport $report

 # All validation is complete. Scope merges can be replayed if interrupted.
 # Keep temporary files outside scopes so a killed writer cannot block validation.
 if($scopeWrites.Count){
  $null=New-Item -ItemType Directory (Join-Path $DataPath scopes) -Force
  foreach($destination in $scopeWrites.Keys){Save-TfCiAtomicJson $scopeWrites[$destination] $destination -TemporaryDirectory $DataPath}
 }
 if($currentHash -cne $targetHash){Save-CiJson $state $statePath}
 if($writeReport){Save-CiJson $report $coveragePath}
 if($env:GITHUB_STEP_SUMMARY){
  Add-Content $env:GITHUB_STEP_SUMMARY ('### Weekly '+$Mode+' coverage')
  Add-Content $env:GITHUB_STEP_SUMMARY "Source catalog: $($report.SourceCatalogApplications) IDs; selected: $($report.SelectedApplications); assessed: $($report.AssessedApplications); successful token observations: $($report.SuccessfulApplications). Selected-set completion: $($report.Complete). Pending batches: $($report.PendingBatches); exhausted: $($report.ExhaustedBatches)."
  Add-Content $env:GITHUB_STEP_SUMMARY "Resource pairs: assessed $($report.AssessedPairs)/$($report.SelectedPairs); successful $($report.SuccessfulPairs), across $($report.ResourceIds.Count) resources. Successful apps count once even if multiple resources succeed."
  if($null -ne $report.DeepSelectionHistoryApplications){
   Add-Content $env:GITHUB_STEP_SUMMARY "Deep history: $($report.DeepSelectionHistoryApplications) public IDs selected; $($report.NeverDeepSelectedCallbackCandidates) callback candidates never selected. Selection history does not establish completed flow testing."
  }
 }
 $report
}
}finally{
 if($locked){$mutex.ReleaseMutex()}
 $mutex.Dispose()
}
