Describe 'PowerShell published catalog success envelope' -Skip:(-not $IsLinux) {
    BeforeAll {
        . (Join-Path $PSScriptRoot '../src/TokenForge/Private/NativeEvidence.ps1')
        $revision = 'a' * 40
        $stub = Join-Path $TestDrive 'catalog-stub'
        $failure = 'Native published catalog query failed. Check the executable, snapshot files, revision, trusted manifest and query options. Details suppressed.'

        function Invoke-StubCatalog($Version, $Count, $Applications) {
            $json = '{"SchemaVersion":' + $Version + ',"CatalogRevision":"' + $revision +
                '","Count":' + $Count + ',"Applications":' + $Applications + '}'
            Set-Content -LiteralPath $stub -Value ("#!/bin/sh", "cat <<'JSON'", $json, 'JSON')
            [IO.File]::SetUnixFileMode($stub, 'UserRead, UserWrite, UserExecute')
            Invoke-TokenForgePublishedCatalog -NativeExecutablePath $stub -ArgumentList @('catalog', 'search') -CatalogRevision $revision
        }
    }

    It 'rejects the schema version <Version> with the redacted adapter error' -ForEach @(
        @{ Version = '"1"' }
        @{ Version = 'true' }
        @{ Version = '1.0' }
        @{ Version = '1e0' }
        @{ Version = '2' }
    ) {
        { Invoke-StubCatalog $Version 0 '[]' } | Should -Throw -ExpectedMessage $failure
    }

    It 'rejects application rows <Applications> with the redacted adapter error' -ForEach @(
        @{ Applications = '[null]'; Count = 1 }
        @{ Applications = '[42]'; Count = 1 }
        @{ Applications = '["row"]'; Count = 1 }
        @{ Applications = '[[]]'; Count = 1 }
        @{ Applications = '[{},null]'; Count = 2 }
    ) {
        { Invoke-StubCatalog 1 $Count $Applications } | Should -Throw -ExpectedMessage $failure
    }

    It 'returns one envelope with an empty applications array' {
        $results = @(Invoke-StubCatalog 1 0 '[]')
        $results.Length | Should -Be 1
        $results[0]['Count'] | Should -Be 0
        ($results[0]['Applications'] -is [array]) | Should -BeTrue
        $results[0]['Applications'].Length | Should -Be 0
    }

    It 'accepts an application object' {
        $result = Invoke-StubCatalog 1 1 '[{"Name":"Synthetic application"}]'
        $result['Applications'][0]['Name'] | Should -BeExactly 'Synthetic application'
    }
}
