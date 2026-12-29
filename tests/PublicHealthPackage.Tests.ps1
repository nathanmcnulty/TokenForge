BeforeDiscovery {$hasAcceptedFixture=[bool]($env:TOKENFORGE_TEST_ACCEPTED_PACKAGE -and (Test-Path (Join-Path $env:TOKENFORGE_TEST_ACCEPTED_PACKAGE 'public-health-package.json') -PathType Leaf))}
BeforeAll {
    $repo=Split-Path $PSScriptRoot -Parent
    $native=$env:TOKENFORGE_TEST_NATIVE
    if(-not $native){throw 'Package provenance tests require the reviewed Linux package.'}
    . "$repo/scripts/TokenForgePublicHealth.ps1"
    Initialize-TokenForgeHealthRuntime $native
    $head=(& git -C $repo rev-parse HEAD).Trim()
    function Write-PackageReceipt([string]$Path,$Value){ConvertTo-Json -InputObject $Value -Depth 30|Set-Content -LiteralPath $Path -Encoding utf8NoBOM}
    function New-PackageBuildFixture {
        $root=Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $package=Join-Path $root build
        $dllDir=Join-Path $package src/TokenForge/lib/net10.0
        $null=[IO.Directory]::CreateDirectory($dllDir,[IO.UnixFileMode]448)
        Copy-Item -LiteralPath $native -Destination (Join-Path $package tokenforge)
        Copy-Item -LiteralPath (Join-Path (Split-Path $native -Parent) src/TokenForge/lib/net10.0/TokenForge.Credentials.dll) -Destination $dllDir
        $inputs=[ordered]@{}
        foreach($p in @(& git -C $repo ls-files -- global.json native src/TokenForge/Core scripts/Build-TokenForgeNative.ps1 scripts/Build-TokenForgeCredentials.ps1 scripts/Copy-TokenForgePackageSource.ps1)){$inputs[$p]=(Get-FileHash -LiteralPath (Join-Path $repo $p)).Hash.ToLowerInvariant()}
        $files=[ordered]@{}
        foreach($f in Get-ChildItem -LiteralPath $package -Recurse -File){$files[[IO.Path]::GetRelativePath($package,$f.FullName)]=(Get-FileHash -LiteralPath $f.FullName).Hash.ToLowerInvariant()}
        $receipt=@{schemaVersion=1;kind='TokenForgePublicHealthExactLinuxBuild';sourceRevision=$head;runtime='linux-x64';sdk='10.0.401';nativeInputs=$inputs;files=$files}
        $path=Join-Path $root receipt.json;Write-PackageReceipt $path $receipt
        return @{Root=$root;Package=$package;Receipt=$receipt;ReceiptPath=$path;Output=(Join-Path $root output)}
    }
    function Invoke-PackageFixture($Fixture){& "$repo/scripts/New-TokenForgePublicHealthPackage.ps1" -RebuiltPackagePath $Fixture.Package -BuildReceiptPath $Fixture.ReceiptPath -OutputPath $Fixture.Output -SourceRevision $head}
}
Describe 'Rebuilt public health package source custody' {
    It 'rejects the previously accepted package after compilation inputs change' -Skip:(-not $hasAcceptedFixture) {
        $package=$env:TOKENFORGE_TEST_ACCEPTED_PACKAGE
        (Get-FileHash (Join-Path $package public-health-package.json)).Hash.ToLowerInvariant()|Should -BeExactly '093fb116ad5c10575f27105e447419b1a13fb67c144f6b085a3b9a1b07e3189c'
        $out=Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        {& "$repo/scripts/New-TokenForgePublicHealthPackage.ps1" -AcceptedPackagePath $package -OutputPath $out -SourceRevision $head}|Should -Throw '*compilation inventory differs*'
        Test-Path $out|Should -BeFalse
    }
    It 'rejects an unpinned accepted-package manifest before creating output' {
        $root=Join-Path $TestDrive ([guid]::NewGuid().ToString('N'));$null=[IO.Directory]::CreateDirectory($root,[IO.UnixFileMode]448)
        [IO.File]::WriteAllText((Join-Path $root public-health-package.json),'{}')
        $out=Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        {& "$repo/scripts/New-TokenForgePublicHealthPackage.ps1" -AcceptedPackagePath $root -OutputPath $out -SourceRevision $head}|Should -Throw '*reviewed receipt*'
        Test-Path $out|Should -BeFalse
    }
    It 'allows a prior compilation commit only with identical complete native input blobs' {
        $f=New-PackageBuildFixture
        $built=(& git -C $repo log -1 --format=%H -- global.json native src/TokenForge/Core scripts/Build-TokenForgeNative.ps1 scripts/Build-TokenForgeCredentials.ps1 scripts/Copy-TokenForgePackageSource.ps1).Trim()
        $f.Receipt.sourceRevision=$built;Write-PackageReceipt $f.ReceiptPath $f.Receipt
        $result=Invoke-PackageFixture $f|ConvertFrom-Json -AsHashtable
        $result.nativeSource|Should -BeExactly $built
        $result.sourceRevision|Should -BeExactly $head
    }
    It 'rejects an available prior source with different compilation inputs' {
        $f=New-PackageBuildFixture
        $f.Receipt.sourceRevision='9f6b4f2fea2e7afb9b80dfb14a707a47ff9ed0c7'
        Write-PackageReceipt $f.ReceiptPath $f.Receipt
        {Invoke-PackageFixture $f}|Should -Throw '*build revision*'
        Test-Path $f.Output|Should -BeFalse
    }
    It 'assembles reviewed binaries only when complete input and payload hashes match owning HEAD' {
        $f=New-PackageBuildFixture
        $result=Invoke-PackageFixture $f|ConvertFrom-Json -AsHashtable
        $result.nativeBuild|Should -BeExactly RebuiltExactSource
        $result.nativeSource|Should -BeExactly $head
        $result.buildReceiptSha256|Should -BeExactly (Get-FileHash $f.ReceiptPath).Hash.ToLowerInvariant()
        $result.published|Should -BeFalse
        $manifest=Get-Content (Join-Path $f.Output linux-x64/public-health-package.json) -Raw|ConvertFrom-Json -AsHashtable
        $manifest.nativeInputsVerified|Should -Be $f.Receipt.nativeInputs.Count
        $manifest.files.tokenforge.sha256|Should -BeExactly $f.Receipt.files.tokenforge
        $manifest.operationalPublication|Should -BeFalse
        $second=Join-Path $f.Root repeat
        $repeat=& pwsh -NoProfile -File "$repo/scripts/New-TokenForgePublicHealthPackage.ps1" -RebuiltPackagePath $f.Package -BuildReceiptPath $f.ReceiptPath -OutputPath $second -SourceRevision $head
        $LASTEXITCODE|Should -Be 0
        ($repeat|ConvertFrom-Json).sha256|Should -BeExactly $result.sha256
        (Get-FileHash (Join-Path $second linux-x64/public-health-package.json)).Hash|Should -BeExactly (Get-FileHash (Join-Path $f.Output linux-x64/public-health-package.json)).Hash
    }
    It 'refuses a stale build source label before creating output' {
        $f=New-PackageBuildFixture;$f.Receipt.sourceRevision='0'*40;Write-PackageReceipt $f.ReceiptPath $f.Receipt
        {Invoke-PackageFixture $f}|Should -Throw '*receipt identity*'
        Test-Path $f.Output|Should -BeFalse
    }
    It 'refuses an omitted native input rather than accepting a caller-selected subset' {
        $f=New-PackageBuildFixture;$f.Receipt.nativeInputs.Remove('native/TokenForge.Core/ApplicationCatalogStore.cs');Write-PackageReceipt $f.ReceiptPath $f.Receipt
        {Invoke-PackageFixture $f}|Should -Throw '*inventory is incomplete*'
        Test-Path $f.Output|Should -BeFalse
    }
    It 'refuses a stale native input hash even when binaries match the fixed pins' {
        $f=New-PackageBuildFixture;$f.Receipt.nativeInputs['native/TokenForge.Core/ApplicationCatalogStore.cs']='0'*64;Write-PackageReceipt $f.ReceiptPath $f.Receipt
        {Invoke-PackageFixture $f}|Should -Throw '*inputs differ*'
        Test-Path $f.Output|Should -BeFalse
    }
    It 'refuses a modified compiled payload even if source inputs match' {
        $f=New-PackageBuildFixture
        [IO.File]::AppendAllText((Join-Path $f.Package tokenforge),'modified')
        {Invoke-PackageFixture $f}|Should -Throw '*bytes changed*'
        Test-Path $f.Output|Should -BeFalse
    }
    It 'refuses an unrecorded extra file before copying any payload' {
        $f=New-PackageBuildFixture
        [IO.File]::WriteAllText((Join-Path $f.Package extra.txt),'unrecorded')
        {Invoke-PackageFixture $f}|Should -Throw '*inventory differs*'
        Test-Path $f.Output|Should -BeFalse
    }
    It 'refuses receipt-authorized extra data outside the tracked source layout' {
        $f=New-PackageBuildFixture
        $path=Join-Path $f.Package private.json
        [IO.File]::WriteAllText($path,'private-data')
        $f.Receipt.files['private.json']=(Get-FileHash $path).Hash.ToLowerInvariant();Write-PackageReceipt $f.ReceiptPath $f.Receipt
        {Invoke-PackageFixture $f}|Should -Throw '*not a tracked source artifact*'
        Test-Path $f.Output|Should -BeFalse
    }
    It 'refuses symlink payloads even when their bytes match' {
        $f=New-PackageBuildFixture
        $path=Join-Path $f.Package tokenforge
        Remove-Item -LiteralPath $path
        $null=[IO.File]::CreateSymbolicLink($path,$native)
        {Invoke-PackageFixture $f}|Should -Throw '*Linked*'
        Test-Path $f.Output|Should -BeFalse
    }
    It 'compares historical build inputs and rejects drift without the retired package' {
        # Real global.json from 0a1704d. Never substitute this input for a package receipt.
        $fixture=Join-Path $PSScriptRoot fixtures/public-health-history
        $root=New-Item -ItemType Directory -Path (Join-Path $TestDrive ([guid]::NewGuid().ToString('N')))
        $inputPath=Join-Path $root.FullName global.json
        Copy-Item -LiteralPath (Join-Path $fixture global.json) -Destination $inputPath
        $inputs=@{'global.json'='a0dcc4ee0c1b8044f9498734741bd764d5c2585f4d0d8e31e27e26e9662f751f'}
        $check=Join-Path $repo scripts/Test-TokenForgeHistoricalPackageInputs.ps1
        {& $check -SourceRoot $root.FullName -NativeInputs $inputs}|Should -Not -Throw
        [IO.File]::AppendAllText($inputPath, ' ')
        {& $check -SourceRoot $root.FullName -NativeInputs $inputs}|Should -Throw '*rebuild and review required*'
    }
    It 'keeps the two historical packaging exceptions bound to the reviewed overlay' {
        $receipt = Get-Content -Raw -LiteralPath "$repo/docs/archive/receipts/public-metadata-health-validation.json" | ConvertFrom-Json
        $check = Join-Path $repo scripts/Test-TokenForgeHistoricalPackageInputs.ps1
        $pins = & $check -SourceRoot $repo -NativeInputs @{}
        $pins.Driver | Should -BeExactly $receipt.package.reviewedPackagingDriverSha256
        $pins.Copy | Should -BeExactly $receipt.package.reviewedPackagingCopySha256
        foreach ($file in 'scripts/Build-TokenForgeNative.ps1', 'scripts/Copy-TokenForgePackageSource.ps1') {
            # Even an input list that matches today's builder cannot authorize it here.
            $inputs = @{ $file = (Get-FileHash -LiteralPath "$repo/$file").Hash.ToLowerInvariant() }
            { & $check -SourceRoot $repo -NativeInputs $inputs } | Should -Throw '*rebuild and review required*'
        }
    }
    It 'refuses the historical baseline once native compilation inputs changed' -Skip:(-not $env:TOKENFORGE_TEST_BASE_PACKAGE) {
        $base=$env:TOKENFORGE_TEST_BASE_PACKAGE
        $out=Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        {& "$repo/scripts/New-TokenForgePublicHealthPackage.ps1" -BasePackagePath $base -OutputPath $out -SourceRevision $head}|Should -Throw '*rebuild and review required*'
        Test-Path $out|Should -BeFalse
    }
}
