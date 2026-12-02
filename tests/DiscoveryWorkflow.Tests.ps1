BeforeAll {
 $workflow=Get-Content "$PSScriptRoot/../.github/workflows/discovery.yml" -Raw
 function Get-PrepareGuard($name){
  $step=[regex]::Match($workflow,"(?m)^      - name: $([regex]::Escape($name))\r?\n(?:        id: \w+\r?\n)?        if: ([^\r\n]+)")
  if(-not $step.Success){throw "Missing workflow guard for $name"}
  $step.Groups[1].Value
 }
 function Test-PrepareGuard($name,$plan,$work,$ready,$validation){
  $values=@{
   'steps.plan.outputs.has_plan'=$plan
   'steps.plan.outputs.has_work'=$work
   'steps.no_worker_publish.outputs.ready'=$ready
  }
  foreach($clause in (Get-PrepareGuard $name) -split ' && '){
   if($clause -ceq '!inputs.validation_only'){
    if($validation){return $false}
   }elseif($clause -cmatch "^(\S+) == '(True|False)'$" -and $values.ContainsKey($Matches[1])){
    if($values[$Matches[1]] -cne $Matches[2]){return $false}
   }else{throw "Unexpected prepare guard: $clause"}
  }
  return $true
 }

 # Extract only ID parsing and validation. The seed and coordinator are never invoked.
 $prefix=[regex]::Match($workflow,'(?ms)^          \$options=@\{\}\r?\n.*?(?=^            \$source=)')
 if(-not $prefix.Success){throw 'Missing isolated validation boundary'}
 $validateIds=[scriptblock]::Create($prefix.Value+"}`n"+'$options.AppId')
}
Describe 'Offline discovery workflow contract' {
 It 'retains manual dispatch and the publication hold' {
  $triggers=[regex]::Match($workflow,'(?ms)^on:\r?\n(.*?)^permissions:').Groups[1].Value
  @([regex]::Matches($triggers,'(?m)^  (\w+):') | ForEach-Object {$_.Groups[1].Value}) | Should -Be @('workflow_dispatch')
  $workflow | Should -Match '(?ms)^  push:\r?\n.*?^    if: \$\{\{ false \}\}\r?$'
 }
 It 'selects the expected prepare steps for <case>' -ForEach @(
  @{case='no plan';plan='False';work='False';ready='';inline=$false;recipe=$false;prepared=$false;validation=$false}
  @{case='zero-worker plan';plan='True';work='False';ready='True';inline=$true;recipe=$true;prepared=$false;validation=$false}
  @{case='work plan';plan='True';work='True';ready='';inline=$false;recipe=$true;prepared=$true;validation=$false}
  @{case='isolated zero-worker plan';plan='True';work='False';ready='';inline=$false;recipe=$true;prepared=$false;validation=$true}
 ){
  Test-PrepareGuard 'Validate publication when no token workers are needed' $plan $work $ready $validation | Should -Be $inline
  Test-PrepareGuard 'Save validated data without a separate publisher job' $plan $work $ready $validation | Should -Be $inline
  Test-PrepareGuard 'Upload public recipe' $plan $work $ready $validation | Should -Be $recipe
  Test-PrepareGuard 'Upload prepared public data' $plan $work $ready $validation | Should -Be $prepared
 }
 It 'accepts two distinct IDs including repeated spellings and rejects three' {
  $previous=@{APP_IDS=$env:APP_IDS;MODE=$env:MODE;VALIDATION_ONLY=$env:VALIDATION_ONLY}
  try {
   $env:MODE='Deep'
   $env:VALIDATION_ONLY='true'
   $first='abcdefab-cdef-abcd-efab-cdefabcdefab'
   $second='22222222-2222-2222-2222-222222222222'
   $third='33333333-3333-3333-3333-333333333333'
   $env:APP_IDS="$first,$second"
   @(& $validateIds).Count | Should -Be 2
   $env:APP_IDS="$first,$second,$($first.ToUpperInvariant()),{$second},$first"
   @(& $validateIds).Count | Should -Be 2
   $env:APP_IDS="$first,$second,$third"
   {& $validateIds} | Should -Throw '*1-2 distinct explicit app IDs*'
  }finally{
   foreach($name in $previous.Keys){[Environment]::SetEnvironmentVariable($name,$previous[$name])}
  }
 }
}
