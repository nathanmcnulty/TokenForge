Describe 'Native JSON process output' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '../src/TokenForge/Private/NativeEvidence.ps1')
        $python = (Get-Command python3 -CommandType Application -TotalCount 1 -ErrorAction Stop).Source

        function Invoke-TestJsonProcess([string]$Program, [int]$Limit, [int]$Timeout = 5000) {
            $start = [Diagnostics.ProcessStartInfo]::new($python)
            $start.ArgumentList.Add('-I')
            $start.ArgumentList.Add('-c')
            $start.ArgumentList.Add($Program)
            Invoke-TokenForgeNativeJsonProcess $start -Operation 'fixture' -TimeoutHint '; retry the fixture' `
                -MaximumStdoutBytes $Limit -TimeoutMilliseconds $Timeout
        }
    }

    It 'accepts an exact UTF-8 byte boundary and discards concurrent stderr' {
        $program = 'import sys; sys.stderr.buffer.write(b"diagnostic" * 100000); sys.stdout.buffer.write(b"\x22\xc3\xa9\x22")'
        Invoke-TestJsonProcess $program 4 | Should -BeExactly '"é"'
        Invoke-TestJsonProcess 'import sys; sys.stdout.buffer.write(b"\xef\xbb\xbf{}")' 5 |
            Should -BeExactly '{}'
    }

    It 'rejects output above the byte limit before waiting for process exit' {
        $program = 'import sys, time; sys.stdout.write("x" * 1024); sys.stdout.flush(); time.sleep(10)'
        { Invoke-TestJsonProcess $program 32 } | Should -Throw 'Native fixture operation failed; details suppressed.'
    }

    It 'preserves the timeout diagnostic and redacts nonzero process output' {
        { Invoke-TestJsonProcess 'import time; time.sleep(10)' 32 500 } |
            Should -Throw 'Native fixture operation timed out; retry the fixture.'
        { Invoke-TestJsonProcess 'import sys; sys.stderr.write("test stderr"); sys.exit(2)' 32 } |
            Should -Throw 'Native fixture operation failed; details suppressed.'
    }

    It 'keeps the deadline when an exited process leaves its stderr pipe open' {
        $program = 'import subprocess, sys; subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(2)"], stdout=subprocess.DEVNULL); print("{}")'
        { Invoke-TestJsonProcess $program 32 500 } |
            Should -Throw 'Native fixture operation timed out; retry the fixture.'
    }
}

Describe 'Offline catalog package smoke' {
    BeforeAll {
        $python = (Get-Command python3 -CommandType Application -TotalCount 1 -ErrorAction Stop).Source
        $native = $env:TOKENFORGE_TEST_NATIVE
        if (-not $native) { throw 'Offline catalog smoke requires TOKENFORGE_TEST_NATIVE.' }

        function Assert-CatalogScript([string]$Script, [string[]]$Arguments) {
            $PSNativeCommandUseErrorActionPreference = $false
            & $python -I -B (Join-Path $PSScriptRoot $Script) @Arguments *> $null
            $LASTEXITCODE | Should -Be 0 -Because "$Script must complete"
        }
    }

    It 'consumes synthetic evidence histories with the selected native executable and no skips' {
        Assert-CatalogScript '../scripts/Invoke-TokenForgeOfflineReviewValidation.py' @(
            '--preset', 'CatalogEvidence', '--native', $native
        )
    }

    It 'replays the source walkthrough without installing a wheel' {
        Assert-CatalogScript 'CatalogGuide.test.py' @($native)
    }

    It 'checks the committed interface matrix against the bindings without rewriting it' {
        Assert-CatalogScript '../scripts/Generate-CatalogCapabilities.py' @($native, '--check')
    }

    It 'checks MCP ID filtering and recovery after cache fill errors' {
        Assert-CatalogScript 'PublishedCatalogMcpIdSearch.test.py' @($native)
    }

    It 'checks synthetic benchmark samples and comparison logic without a speed threshold' {
        Assert-CatalogScript 'CatalogRegression.test.py' @($native)
    }

    It 'checks streaming scope evidence, malformed audit bytes and dated observations' {
        Assert-CatalogScript 'PublishedCatalogScopeEvidence.test.py' @($native)
    }

    It 'matches the synthetic catalog query contract through the CLI' {
        $PSNativeCommandUseErrorActionPreference = $false
        & $python -I (Join-Path $PSScriptRoot 'PublishedCatalogSearch.test.py') --synthetic-only $native | Out-Null
        $LASTEXITCODE | Should -Be 0
    }

    It 'agrees on filtered pages and failure semantics across CLI, MCP, Python and PowerShell' {
        $PSNativeCommandUseErrorActionPreference = $false
        & $python -I -B (Join-Path $PSScriptRoot 'PublishedCatalogBindingContract.test.py') $native | Out-Null
        $LASTEXITCODE | Should -Be 0
    }

    It 'validates synthetic snapshot inputs and CLI output against the catalog schemas' {
        $PSNativeCommandUseErrorActionPreference = $false
        $snapshot = Join-Path $TestDrive 'snapshot'
        $null = New-Item -ItemType Directory -Path $snapshot
        $generate = @'
from pathlib import Path
import runpy
import sys

fixture = runpy.run_path(sys.argv[1])["contract_fixture"](Path(sys.argv[2]))
print(fixture["revision"])
'@
        $revision = & $python -I -c $generate (Join-Path $PSScriptRoot 'PublishedCatalogSearch.test.py') $snapshot
        $LASTEXITCODE | Should -Be 0
        $schemas = Join-Path $PSScriptRoot '../docs/schemas'
        foreach ($name in 'applications', 'applications.non-verified', 'applications.verified-evidence') {
            Test-Json -LiteralPath (Join-Path $snapshot "$name.json") -SchemaFile (Join-Path $schemas "$name.schema.json") |
                Should -BeTrue
        }

        $result = & $native catalog search --snapshot $snapshot --revision $revision --include-non-verified
        $LASTEXITCODE | Should -Be 0
        Test-Json -Json ($result -join "`n") -SchemaFile (Join-Path $schemas 'catalog-result.schema.json') |
            Should -BeTrue

        $id = ($result | ConvertFrom-Json).Applications[0].AppId
        $lookup = & $native catalog get --snapshot $snapshot --revision $revision --id $id --evidence-summary
        $LASTEXITCODE | Should -Be 0
        $schema = Join-Path $schemas 'catalog-result.schema.json'
        Test-Json -Json ($lookup -join "`n") -SchemaFile $schema | Should -BeTrue
        $invalid = $lookup | ConvertFrom-Json -AsHashtable -DateKind String
        $invalid.EvidenceSummary.LookupStatus = 'noMatchInSuppliedEvidence'
        Test-Json -Json ($invalid | ConvertTo-Json -Depth 64) -SchemaFile $schema -ErrorAction SilentlyContinue |
            Should -BeFalse

        $result = & $native catalog search --snapshot $snapshot --revision $revision --projection compact --page-size 2
        $LASTEXITCODE | Should -Be 0
        $compactJson = $result -join "`n"
        Test-Json -Json $compactJson -SchemaFile (Join-Path $schemas 'catalog-result.schema.json') |
            Should -BeTrue
        $mixed = $compactJson | ConvertFrom-Json -AsHashtable
        $mixed.Applications[0].Remove('MatchedNames')
        $mixed.Applications[0].MatchingEvidence = @()
        Test-Json -Json ($mixed | ConvertTo-Json -Depth 64) -SchemaFile (Join-Path $schemas 'catalog-result.schema.json') -ErrorAction SilentlyContinue |
            Should -BeFalse

        $resource = '12345678-0000-0000-0000-000000000002'
        $result = & $native catalog search --snapshot $snapshot --revision $revision --resource $resource --scope Read --scope Write
        $LASTEXITCODE | Should -Be 0
        $resultJson = $result -join "`n"
        $grant = ($resultJson | ConvertFrom-Json).Applications[0].MatchingEvidence[0].Claims[0].MatchingGrants[0]
        $grant.ResourceId | Should -BeExactly " `t${resource}`r`n"
        Test-Json -Json $resultJson -SchemaFile (Join-Path $schemas 'catalog-result.schema.json') |
            Should -BeTrue
    }

    It 'serves the generated catalog over MCP stdio' {
        $PSNativeCommandUseErrorActionPreference = $false
        # Exercise the documented two-file smoke outside the checkout.
        foreach ($script in 'PublishedCatalogMcp.test.py', 'PublishedCatalogSearch.test.py') {
            Copy-Item (Join-Path $PSScriptRoot $script) $TestDrive
        }
        & $python -I (Join-Path $TestDrive 'PublishedCatalogMcp.test.py') --synthetic-only $native | Out-Null
        $LASTEXITCODE | Should -Be 0
    }

    It 'reports redacted MCP startup errors for missing and invalid evidence' {
        $PSNativeCommandUseErrorActionPreference = $false
        & $python -I (Join-Path $PSScriptRoot 'PublishedCatalogMcpStartup.test.py') $native | Out-Null
        $LASTEXITCODE | Should -Be 0
    }
}
