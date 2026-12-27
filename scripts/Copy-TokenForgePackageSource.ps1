#Requires -Version 7.6
# Build input is a Git checkout. Copy tracked source files, never local state.
function Copy-TokenForgePackageSource {
 [CmdletBinding()]
 param([Parameter(Mandatory)][string]$SourceRoot,[Parameter(Mandatory)][string]$DestinationRoot,
  [Parameter(Mandatory)][ValidateSet('src/TokenForge','manifests','docs')][string]$Prefix)
 $ErrorActionPreference='Stop'
 $source=Resolve-TokenForgePackagePath $SourceRoot
 $destination=Resolve-TokenForgePackagePath $DestinationRoot
 $start=[Diagnostics.ProcessStartInfo]::new('git')
 $start.StandardOutputEncoding=[Text.UTF8Encoding]::new($false,$true)
 $start.UseShellExecute=$false;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
 foreach($argument in @('-C',$source,'ls-files','--cached','-z','--',"$Prefix/")){$start.ArgumentList.Add($argument)}
 $process=[Diagnostics.Process]::Start($start)
 try{
  $stdout=$process.StandardOutput.ReadToEndAsync();$stderr=$process.StandardError.ReadToEndAsync()
  if(-not $process.WaitForExit(30000)){$process.Kill($true);throw 'Package source discovery timed out.'}
  if($process.ExitCode){throw 'Package source requires a readable Git checkout.'}
  try{$tracked=$stdout.GetAwaiter().GetResult()}catch{throw 'Package source listing must use valid UTF-8.'}
  if($tracked.Length -gt 4194304){throw 'Package source listing exceeded its bound.'}
 }finally{$process.Dispose()}
 $paths=@($tracked.Split([char]0,[StringSplitOptions]::RemoveEmptyEntries))
 if(-not $paths.Count){throw 'Required package source files are missing.'}
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($relative in $paths){
  if(-not $relative.StartsWith("$Prefix/",[StringComparison]::Ordinal) -or $relative -match '[\\\x00-\x1f\x7f]' -or @($relative.Split('/') | Where-Object {$_ -in @('','.', '..')}).Count -gt 0 -or -not $seen.Add($relative)){throw 'Invalid package source path.'}
  if($Prefix -eq 'docs' -and -not $relative.EndsWith('.md',[StringComparison]::Ordinal)){continue}
  $sourceFile=Join-Path $source $relative
  for($part=$sourceFile;$part;$part=[IO.Path]::GetDirectoryName($part)){
   $item=Get-Item -LiteralPath $part -Force
   if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Package source paths must not contain links.'}
   if($part -eq $source){break}
  }
  if(-not [IO.File]::Exists($sourceFile)){throw 'Required package source must be a regular file.'}
  $targetFile=Join-Path $destination $relative
  $null=New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($targetFile)) -Force
  Copy-Item -LiteralPath $sourceFile -Destination $targetFile
 }
}

function Resolve-TokenForgePackagePath([string]$Path) {
 $provider=$drive=$null
 $absolute=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path,[ref]$provider,[ref]$drive)
 if($provider.Name -ne 'FileSystem'){throw 'A filesystem package path is required.'}
 return $absolute
}

function Assert-TokenForgePackageCheckout([string]$SourceRoot) {
 # Check exact bytes, including line endings that git diff may normalize.
 $inputs=@('global.json','native','src/TokenForge','docs','scripts','manifests','README.md','SECURITY.md','THIRD-PARTY-NOTICES.md')
 & git -C $SourceRoot diff --quiet --cached HEAD -- @inputs
 if($LASTEXITCODE){throw 'Package index differs from HEAD.'}
 $extra=@(& git -C $SourceRoot ls-files --others --exclude-standard -- native src/TokenForge/Core)
 if($LASTEXITCODE -or $extra.Count){throw 'Unexpected compilation inputs in package checkout.'}
 $tree=@(& git -C $SourceRoot -c core.quotePath=false ls-tree -r HEAD -- @inputs)
 if($LASTEXITCODE -or !$tree.Count){throw 'Missing package source revision.'}
 $files=[Collections.Generic.List[string]]::new()
 $expected=[Collections.Generic.List[string]]::new()
 foreach($line in $tree){
  if($line -cnotmatch '^100(?:644|755) blob ([0-9a-f]+)\t([^"]+)$'){throw 'Unsupported Git package entry.'}
  $expected.Add($Matches[1])
  $files.Add($Matches[2])
 }
 # Bound the argument vector on platforms with short command-line limits.
 for($i=0;$i -lt $files.Count;$i+=64){
  $batch=$files.GetRange($i,[Math]::Min(64,$files.Count-$i)).ToArray()
  $actual=@(& git -C $SourceRoot hash-object --no-filters -- @batch)
  if($LASTEXITCODE -or $actual.Count -ne $batch.Count){throw 'Package source files unavailable.'}
  for($j=0;$j -lt $batch.Count;$j++){
   if($actual[$j] -cne $expected[$i+$j]){throw "Package source differs from HEAD at $($batch[$j])."}
  }
 }
}
