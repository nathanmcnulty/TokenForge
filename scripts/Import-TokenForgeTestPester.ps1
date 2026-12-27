# Dot-source in each fresh test process so Pester is available to the caller.
param([string]$ManifestPath)

if (!$ManifestPath) {
    $ManifestPath = (Get-Module -ListAvailable Pester |
        Where-Object Version -eq '6.2.0' | Select-Object -First 1).Path
}
if (!$ManifestPath -or [IO.Path]::GetFileName($ManifestPath) -ne 'Pester.psd1') {
    throw 'Supply a trusted Pester 6.2.0 installation with -PesterManifest.'
}
$ManifestPath = (Resolve-Path -LiteralPath $ManifestPath -ErrorAction Stop).ProviderPath
# Pester invokes this separate script for each container. A damaged copy can
# still report the right version and discover every test without running any.
$scopeScript = Join-Path (Split-Path -Parent $ManifestPath) 'Pester.ScriptScope.ps1'
if (!(Test-Path -LiteralPath $scopeScript -PathType Leaf) -or
    (Get-FileHash -LiteralPath $scopeScript -Algorithm SHA256).Hash -ne
        'e81800adbea80275c85defdc491411dc5fe664441e6397ea347ed43ca4e44535') {
    throw 'Pester.ScriptScope.ps1 differs from Pester 6.2.0. Use -PesterManifest with a clean installation.'
}
Import-Module -Name $ManifestPath -RequiredVersion 6.2.0 -ErrorAction Stop
