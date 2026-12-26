#Requires -Version 7.6
<# .SYNOPSIS
Create a compact gzip download from a validated public application catalog.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
 [Parameter(Mandatory)][string]$InputPath,
 [Parameter(Mandatory)][string]$OutputPath,
 [string]$NativeExecutablePath
)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../src/TokenForge/TokenForge.psd1') -Force
$target=[IO.Path]::GetFullPath($OutputPath)
if(-not $target.EndsWith('.json.gz',[StringComparison]::OrdinalIgnoreCase)){throw 'OutputPath must end in .json.gz.'}
if(Test-Path -LiteralPath $target){throw 'OutputPath already exists; downloads are never overwritten.'}
# Validate once and serialize the same document; never reread an unvalidated source.
$document=Get-TokenForgeApplicationMetadata -Path $InputPath -PublicOnly -NativeExecutablePath $NativeExecutablePath
$json=ConvertTo-Json -InputObject $document -Depth 100 -Compress
$bytes=[Text.UTF8Encoding]::new($false,$true).GetBytes($json)
if($bytes.Length -gt 134217728){throw 'Compact catalog exceeds the supported size.'}
if(-not $PSCmdlet.ShouldProcess($target,'Create a public catalog download')){return}
$temporary=Join-Path ([IO.Path]::GetDirectoryName($target)) ([IO.Path]::GetRandomFileName())
$created=$false
try{
 $options=[IO.FileStreamOptions]::new()
 $options.Mode=[IO.FileMode]::CreateNew;$options.Access=[IO.FileAccess]::ReadWrite;$options.Share=[IO.FileShare]::None
 if(-not $IsWindows){$options.UnixCreateMode=[IO.UnixFileMode]::UserRead -bor [IO.UnixFileMode]::UserWrite}
 $output=[IO.FileStream]::new($temporary,$options);$created=$true
 try{
  $gzip=[IO.Compression.GZipStream]::new($output,[IO.Compression.CompressionLevel]::SmallestSize,$true)
  try{$gzip.Write($bytes,0,$bytes.Length)}finally{$gzip.Dispose()}
  $output.Flush($true);$size=$output.Length
  # Verify the finished stream against the exact validated payload before publication.
  $output.Position=0
  $gzip=[IO.Compression.GZipStream]::new($output,[IO.Compression.CompressionMode]::Decompress,$true)
  try{$actual=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($gzip))}finally{$gzip.Dispose()}
  $expected=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
  if($actual -cne $expected){throw 'Compressed catalog verification failed.'}
 }finally{$output.Dispose()}
 [IO.File]::Move($temporary,$target,$false)
 $created=$false
 [pscustomobject]@{SchemaVersion=1;Applications=$document.Applications.Count;UncompressedBytes=$bytes.Length;CompressedBytes=$size;ContentSha256=$expected.ToLowerInvariant();CredentialOutput=$false}
}catch{
 throw 'Catalog download could not be created; details suppressed.'
}finally{if($created){Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue}}
