# Compare build inputs only. The package builder separately requires the pinned receipt and source.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SourceRoot,
    [Parameter(Mandatory)][Collections.IDictionary]$NativeInputs
)
$ErrorActionPreference='Stop'
# Frozen e93cdcc9 overlay from docs/archive/receipts/public-metadata-health-validation.json.
# Current builders require a new build. Never refresh these pins to match the checkout.
$packagingDriverSha256='475ce7f727c264b021acdcc00baeca1a459be0e2c687fddc2fceeb22be7c94b5'
$packagingCopySha256='ddab6812fb9853c0d057131fb785dad5f2bd14436d66dd67fbb08a621a29a4c8'

# The historical overlay permits only two packaging-specific substitutions.
foreach($entry in $NativeInputs.GetEnumerator()){
    $actual=(Get-FileHash -LiteralPath (Join-Path $SourceRoot $entry.Key)).Hash.ToLowerInvariant()
    $expected=if($entry.Key -ceq 'scripts/Build-TokenForgeNative.ps1'){
        $packagingDriverSha256
    }elseif($entry.Key -ceq 'scripts/Copy-TokenForgePackageSource.ps1'){
        $packagingCopySha256
    }else{
        $entry.Value
    }
    if($actual -cne $expected){throw 'Native compilation inputs changed; rebuild and review required.'}
}
@{Driver=$packagingDriverSha256;Copy=$packagingCopySha256}
