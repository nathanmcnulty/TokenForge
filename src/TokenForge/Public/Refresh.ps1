# Saved metadata only. Planning and projection never acquire or renew a session.
function Get-TokenForgeRefreshPlan {
 [CmdletBinding()]param([Parameter(Mandatory)][string]$InputJson,[DateTimeOffset]$AsOf)
 $json=if($PSBoundParameters.ContainsKey('AsOf')){[TokenForge.Core.AdminWorkflows]::PlanRefresh($InputJson,$AsOf)}else{[TokenForge.Core.AdminWorkflows]::PlanRefresh($InputJson)}
 [TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson($json)
}
function ConvertTo-TokenForgeRefreshHistory {
 [CmdletBinding()]param([Parameter(Mandatory)][string]$PlanJson,[Parameter(Mandatory)][string]$SnapshotJson,[string]$HistoryJson)
 $history=if($PSBoundParameters.ContainsKey('HistoryJson')){$HistoryJson}else{[NullString]::Value}
 [TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson([TokenForge.Core.AdminWorkflows]::CaptureRefreshEvidence($PlanJson,$SnapshotJson,$history))
}
function Resolve-TokenForgeRefreshPath {
 param([string]$Path)
 $provider=$null;$drive=$null
 $fullPath=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path,[ref]$provider,[ref]$drive)
 if($provider.Name -ne 'FileSystem'){throw 'Refresh state requires a filesystem path.'}
 $fullPath
}
function Read-TokenForgeRefreshStatus {
 param([string]$PlanJson,[string]$FullPath)
 $run=[TokenForge.Core.AdminWorkflows]::OpenExistingRefreshRun($PlanJson,$FullPath)
 try{[TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson($run.Status())}finally{$run.Dispose()}
}
function Get-TokenForgeRefreshStatus {
 [CmdletBinding()]param([Parameter(Mandatory)][string]$PlanJson,[Parameter(Mandatory)][string]$StatePath)
 Read-TokenForgeRefreshStatus $PlanJson (Resolve-TokenForgeRefreshPath $StatePath)
}
function Export-TokenForgeRefreshHistory {
 [CmdletBinding()]param([Parameter(Mandatory)][string]$PlanJson,[Parameter(Mandatory)][string]$StatePath,[string]$HistoryJson)
 $fullPath=Resolve-TokenForgeRefreshPath $StatePath
 $run=[TokenForge.Core.AdminWorkflows]::OpenExistingRefreshRun($PlanJson,$fullPath)
 try{
  $history=if($PSBoundParameters.ContainsKey('HistoryJson')){$HistoryJson}else{[NullString]::Value}
  [TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson($run.ProjectHistory($history))
 }finally{$run.Dispose()}
}
function Invoke-TokenForgeRefresh {
 [CmdletBinding()]param([Parameter(Mandatory)][string]$PlanJson,[Parameter(Mandatory)][string]$AccountStateDirectory,[securestring]$EstsAuth,[ValidateSet('ESTSAUTH','ESTSAUTHPERSISTENT')][string]$CookieName='ESTSAUTH',[Threading.CancellationToken]$CancellationToken=[Threading.CancellationToken]::None,[switch]$OperationCheck)
 $AccountStateDirectory=Resolve-TokenForgeRefreshPath $AccountStateDirectory
 $path=[IO.Path]::Combine($AccountStateDirectory,'refresh-run.json')
 $selected=[TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson([TokenForge.Core.AdminWorkflows]::PreflightRefresh($PlanJson,$CookieName,$OperationCheck.IsPresent))
 if($selected.Count -gt 0 -and [IO.File]::Exists($path)){
  $status=Read-TokenForgeRefreshStatus $PlanJson $path
  if(@($status.Requests|Where-Object {$_.Status -cin @('InFlightUnknown','Interrupted')}).Count -gt 0){return $status}
  $completed=@($status.Requests|Where-Object Status -CEQ 'Complete'|ForEach-Object RequestId)
  $selected=@($selected|Where-Object {$_.RequestId -cnotin $completed})
 }
 if(-not $EstsAuth -or $EstsAuth.Length -eq 0){$selected.Acquisition;return}
 foreach($row in $selected){
  if($row.Acquisition.Reason -cne 'ExistingSilentSessionRequired'){throw "Refresh preflight failed for $($row.Acquisition.ToolId): $($row.Acquisition.Reason)."}
 }
 foreach($row in $selected){
  $CancellationToken.ThrowIfCancellationRequested()
  if([IO.File]::Exists($path)){$status=Read-TokenForgeRefreshStatus $PlanJson $path;$request=@($status.Requests|Where-Object RequestId -CEQ $row.RequestId)[0];if($request.Status -ceq 'Complete'){continue};if($request.Status -cin @('InFlightUnknown','Interrupted')){return $status}}
  $result=[TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson([TokenForge.Core.AdminWorkflows]::AcquireRefresh($PlanJson,$AccountStateDirectory,$row.RequestId,$EstsAuth,$CookieName,$CancellationToken,$null,$null,$null,$row.PerformOperationCheck))
  $result
  if($result.Contains('Run') -and $result.Run.InFlightUnknownCount -gt 0){return}
 }
}
function Move-TokenForgeRefreshPlan {
 [CmdletBinding()]param([Parameter(Mandatory)][string]$PlanJson,[Parameter(Mandatory)][string]$AccountStateDirectory)
 $AccountStateDirectory=Resolve-TokenForgeRefreshPath $AccountStateDirectory
 $null=[TokenForge.Core.AdminWorkflows]::AdvanceRefreshRun($PlanJson,$AccountStateDirectory)
}
