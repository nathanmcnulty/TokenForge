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
        $result = Invoke-StubCatalog 1 1 '[{"Name":"Synthetic application","MatchingEvidence":[]}]'
        $result['Applications'][0]['Name'] | Should -BeExactly 'Synthetic application'
    }

    It 'validates batch result identifiers and nested projections before returning any rows' {
        $id = 'abcdef00-0000-0000-0000-000000000001'
        $detail = @{ SchemaVersion = 1; CatalogRevision = $revision; Count = 1
            Applications = @(@{ AppId = $id; MatchingEvidence = @() }) }
        $envelope = @{ SchemaVersion = 1; CatalogRevision = $revision; Results = @(@{ AppId = $id; Result = $detail }) }
        $invoke = {
            $json = ConvertTo-Json -InputObject $envelope -Depth 8 -Compress
            Set-Content -LiteralPath $stub -Value ("#!/bin/sh", "cat <<'JSON'", $json, 'JSON')
            [IO.File]::SetUnixFileMode($stub, 'UserRead, UserWrite, UserExecute')
            Invoke-TokenForgePublishedCatalog -NativeExecutablePath $stub -ArgumentList @('catalog', 'get-many') -CatalogRevision $revision -BatchAppIds @($id)
        }
        (& $invoke).Results[0].Result.Count | Should -Be 1
        $detail.Applications[0].AppId = '00000000-0000-4000-8000-000000000002'
        $invoke | Should -Throw -ExpectedMessage $failure
        $detail.Applications[0].AppId = $id
        $detail.Applications[0].MatchedNames = @()
        $invoke | Should -Throw -ExpectedMessage $failure
    }

    It 'checks the scope batch envelope, nested pair, and token pair before returning results' {
        $app = 'abcdef00-0000-0000-0000-000000000001'
        $resource = 'abcdef00-0000-0000-0000-000000000002'
        $detail = @{ SchemaVersion = 1; CatalogRevision = $revision; AppId = $app; ResourceId = $resource
            PublishedClaims = @{ SchemaVersion = 1; CatalogRevision = $revision; Count = 0; Applications = @() }
            PublicScopeExportSha256 = '9' * 64
            AnonymousObservations = @(@{ ClientId = $app; ResourceId = $resource }) }
        $envelope = @{ SchemaVersion = 1; CatalogRevision = $revision
            Results = @(@{ AppId = $app; ResourceId = $resource; Result = $detail }) }
        $invoke = {
            $json = ConvertTo-Json -InputObject $envelope -Depth 8 -Compress
            Set-Content -LiteralPath $stub -Value ("#!/bin/sh", "cat <<'JSON'", $json, 'JSON')
            [IO.File]::SetUnixFileMode($stub, 'UserRead, UserWrite, UserExecute')
            Invoke-TokenForgePublishedCatalog -NativeExecutablePath $stub -ArgumentList @('catalog', 'get-scope-many') -CatalogRevision $revision -BatchScopePairs @("$app/$resource")
        }
        (& $invoke).Results[0].Result.ResourceId | Should -BeExactly $resource
        $detail.ResourceId = $app
        $invoke | Should -Throw -ExpectedMessage $failure
        $detail.ResourceId = $resource
        $detail.AnonymousObservations[0].ResourceId = $app
        $invoke | Should -Throw -ExpectedMessage $failure
    }
}
