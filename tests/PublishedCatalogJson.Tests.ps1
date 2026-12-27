Describe 'Published catalog JSON projection' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '../src/TokenForge/Private/NativeEvidence.ps1')
        $revision = '0123456789abcdef0123456789abcdef01234567'
        $script:id = 'abcdef00-0000-0000-0000-000000000001'
        $prefix = '{"SchemaVersion":1,"CatalogRevision":"' + $revision + '",'
        $script:search = $prefix + '"Count":0,"Applications":[]'
    }

    It 'preserves ordered, case-sensitive dictionaries, colliding names and date-like strings' {
        $json = @'
{"Count":1,"Keys":2,"Values":3,"Add":4,"Contains":5,"psbase":6,"":7,"$type":8,"$id":9,
 "a.b":{"Name":"2026-03-04T01:02:03.1234567+05:30","name":"2026-03-04","path/\\":"2026-03-04T01:02:03Z"},
 "escaped\u0000key":"\uD83D\uDE00","$values":[{"$ref":"literal"}]}
'@
        $result = ConvertFrom-TokenForgePublishedJson $json 64
        $result | Should -BeOfType ([Management.Automation.OrderedHashtable])
        $expected = ConvertFrom-Json -InputObject $json -AsHashtable -DateKind String -NoEnumerate
        (ConvertTo-Json -InputObject $result -Depth 8 -Compress) |
            Should -BeExactly (ConvertTo-Json -InputObject $expected -Depth 8 -Compress)
        $result['a.b']['Name'] | Should -BeOfType [string]
        $result['a.b']['name'] | Should -BeExactly '2026-03-04'
        $result['a.b'].ContainsKey('NAME') | Should -BeFalse
        $result["escaped`0key"] | Should -BeExactly ([char]::ConvertFromUtf32(0x1F600))
        $result[''] | Should -Be 7
    }

    It 'keeps arrays at every level including empty, singleton and null elements' {
        $result = ConvertFrom-TokenForgePublishedJson '{"items":[[],[null],[[false]],{},null,true]}' 64
        $items = $result['items']
        $items.Length | Should -Be 6
        foreach ($index in 0..2) { ($items[$index] -is [object[]]) | Should -BeTrue }
        $items[0].Length | Should -Be 0
        $items[1].Length | Should -Be 1
        $items[1][0] | Should -BeNullOrEmpty
        ($items[2][0] -is [object[]]) | Should -BeTrue
        [object]::Equals($items[2][0][0], $false) | Should -BeTrue
        $items[3] | Should -BeOfType ([Management.Automation.OrderedHashtable])
        $items[4] | Should -BeNullOrEmpty
        [object]::Equals($items[5], $true) | Should -BeTrue
    }

    It 'matches PowerShell integer, big integer and floating-point types and values' {
        $json = '{"n":[0,-0,-9223372036854775808,9223372036854775807,9223372036854775808,-9223372036854775809,' +
            '1.0,1e0,-0.0,4.94E-324,1e400,' + ('9' * 380) + ']}'
        $values = (ConvertFrom-TokenForgePublishedJson $json 64)['n']
        $expected = (ConvertFrom-Json -InputObject $json -AsHashtable)['n']
        $values.Length | Should -Be $expected.Length
        for ($i = 0; $i -lt $values.Length; $i++) {
            [object]::Equals($values[$i], $expected[$i]) | Should -BeTrue
        }
        [double]::IsNegative($values[8]) | Should -BeTrue
        { ConvertFrom-TokenForgePublishedJson ('{"n":-' + ('9' * 380) + '}') 64 } | Should -Throw
    }

    It 'reads a multi-megabyte result and rejects an escaped duplicate in its last row' {
        $row = '{"ObservedAtUtc":"2026-01-01T00:00:00Z","Scopes":["Read"],"Name":"' + ('x' * 256) + '"}'
        $start = '{"rows":[' + (($row + ',') * 10000)
        $rows = (ConvertFrom-TokenForgePublishedJson ($start + $row + ']}') 64)['rows']
        $rows.Length | Should -Be 10001
        $rows[-1]['ObservedAtUtc'] | Should -BeOfType [string]
        $rows[-1]['Scopes'][0] | Should -BeExactly 'Read'
        { ConvertFrom-TokenForgePublishedJson ($start + '{"Name":1,"N\u0061me":2}]}') 64 } | Should -Throw
    }

    Context 'Native response boundary' -Skip:(-not $IsLinux) {
        BeforeEach {
            $fixture = Join-Path $TestDrive 'response.json'
            $script:query = @{ NativeExecutablePath = '/bin/cat'; ArgumentList = @($fixture); CatalogRevision = $revision }
        }

        It 'allows exactly <Depth> levels for <Kind>' -ForEach @(
            @{ Kind = 'search'; Depth = 64 }
            @{ Kind = 'batch'; Depth = 67 }
        ) {
            $batch = $prefix + '"Results":[{"AppId":"' + $id + '","Result":' + $search + '}}]'
            $options = $query.Clone()
            $head = $search
            if ($Kind -eq 'batch') { $options.BatchAppIds = @($id); $head = $batch }
            foreach ($levels in ($Depth - 1), $Depth) {
                $json = $head + ',"Extra":' + ('[' * $levels) + '"leaf"' + (']' * $levels) + '}'
                Set-Content -LiteralPath $fixture -Value $json
                if ($levels -eq $Depth) {
                    { Invoke-TokenForgePublishedCatalog @options } | Should -Throw '*suppressed*'
                } else {
                    $leaf = (Invoke-TokenForgePublishedCatalog @options)['Extra']
                    for ($i = 0; $i -lt $levels; $i++) { $leaf = $leaf[0] }
                    $leaf | Should -BeExactly 'leaf'
                }
            }
        }

        It 'redacts malformed or ambiguous output and emits no partial result' {
            $valid = $search + ',"Marker":"synthetic-marker"}'
            foreach ($json in @(
                ('[' + $valid + ']'), ($valid + '{}'), ($valid + '/*comment*/'),
                ($search + ',"synthetic-marker":1,}'), ($search + ',"synthetic-marker":[1'),
                ($search + ',"Extra":[{"synthetic-marker":1,"synthetic-\u006darker":2}]}'),
                ($search + ',"Extra":{"":1,"":2}}')
            )) {
                Set-Content -LiteralPath $fixture -Value $json
                $emitted = [Collections.Generic.List[object]]::new()
                $failure = $null
                try { Invoke-TokenForgePublishedCatalog @query | ForEach-Object { $emitted.Add($_) } }
                catch { $failure = $_.Exception.Message }
                $emitted.Count | Should -Be 0
                $failure | Should -Match 'suppressed'
                $failure | Should -Not -Match 'synthetic-marker'
            }
        }

        It 'matches PowerShell conversion of native synthetic search, page, lookup and batch results' -Skip:(!$env:TOKENFORGE_TEST_NATIVE) {
            $snapshot = Join-Path $PSScriptRoot '../docs/examples/catalog'
            foreach ($arguments in @(
                @('search'), @('search', '--projection', 'compact', '--page-size', '1'),
                @('get', '--id', $id, '--evidence-summary'), @('get-many', '--id', $id, '--id', $id)
            )) {
                $raw = & $env:TOKENFORGE_TEST_NATIVE catalog @arguments --snapshot $snapshot --revision $revision
                $LASTEXITCODE | Should -Be 0
                $json = $raw -join "`n"
                $expected = ConvertFrom-Json -InputObject $json -AsHashtable -DateKind String -NoEnumerate
                $depth = if ($arguments[0] -eq 'get-many') { 67 } else { 64 }
                $actual = ConvertFrom-TokenForgePublishedJson $json $depth
                (ConvertTo-Json -InputObject $actual -Compress -Depth 67) |
                    Should -BeExactly (ConvertTo-Json -InputObject $expected -Compress -Depth 67)
            }
        }
    }
}
