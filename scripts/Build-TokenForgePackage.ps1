#Requires -Version 7.6
[CmdletBinding()]
param([string]$OutputPath=(Join-Path $PSScriptRoot '../dist'),[string]$Dotnet='dotnet',[switch]$DevelopmentBuild)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
. (Join-Path $PSScriptRoot Copy-TokenForgePackageSource.ps1)
$OutputPath=Resolve-TokenForgePackagePath $OutputPath
if(-not $DevelopmentBuild){Assert-TokenForgePackageCheckout $root}
$manifest=Test-ModuleManifest (Join-Path $root 'src/TokenForge/TokenForge.psd1')
$null=New-Item -ItemType Directory -Path $OutputPath -Force
$stage=Join-Path ([IO.Path]::GetTempPath()) ('TokenForge-package-'+[guid]::NewGuid())
try {
 $null=New-Item -ItemType Directory -Path $stage
 Copy-TokenForgePackageFiles -Package Module -SourceRoot $root -DestinationRoot $stage
 $null=& (Join-Path $PSScriptRoot 'Build-TokenForgeCredentials.ps1') -OutputPath (Join-Path $stage 'src/TokenForge/lib/net10.0') -Dotnet $Dotnet
 $archive=Join-Path $OutputPath "TokenForge-$($manifest.Version).zip"
 $entries=[Collections.Generic.SortedDictionary[string,IO.FileSystemInfo]]::new([StringComparer]::Ordinal)
 foreach($item in Get-ChildItem -LiteralPath $stage -Recurse) {
  $name=[IO.Path]::GetRelativePath($stage,$item.FullName).Replace([IO.Path]::DirectorySeparatorChar,'/')
  if($item.PSIsContainer) {
   # Compress-Archive emitted nested directories with no immediate files.
   if($item.Parent.FullName -eq $stage -or $item.GetFiles().Length -ne 0){continue}
   $name+='/'
  }
  $entries.Add($name,$item)
 }
 $zipPath=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($archive)
 $tempZip="$zipPath.$([guid]::NewGuid()).tmp"
 $timestamp=[DateTimeOffset]::new(1980,1,1,0,0,0,[TimeSpan]::Zero)
 try {
  $zip=[IO.Compression.ZipFile]::Open($tempZip,[IO.Compression.ZipArchiveMode]::Create)
  try {
   foreach($pair in $entries.GetEnumerator()) {
    $entry=$zip.CreateEntry($pair.Key,[IO.Compression.CompressionLevel]::Optimal)
    $entry.LastWriteTime=$timestamp
    if($pair.Value -is [IO.DirectoryInfo]){continue}
    $source=[IO.File]::OpenRead($pair.Value.FullName)
    try {
     $target=$entry.Open()
     try {$source.CopyTo($target)} finally {$target.Dispose()}
    } finally {$source.Dispose()}
   }
  } finally {$zip.Dispose()}
  [IO.File]::Move($tempZip,$zipPath,$true)
 } finally {[IO.File]::Delete($tempZip)}
 $hash=(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
 [IO.File]::WriteAllText("$zipPath.sha256", "$hash  $([IO.Path]::GetFileName($archive))`n")
 [pscustomobject]@{Path=$archive;Sha256=$hash;Version=$manifest.Version.ToString();Runtime='PowerShell 7.6+'}
} finally {Remove-Item -LiteralPath $stage -Recurse -Force}
