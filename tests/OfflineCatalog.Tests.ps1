Describe 'Offline catalog package smoke' {
    BeforeAll {
        $python = (Get-Command python3 -CommandType Application -TotalCount 1 -ErrorAction Stop).Source
        $native = $env:TOKENFORGE_TEST_NATIVE
        if (-not $native) { throw 'Offline catalog smoke requires TOKENFORGE_TEST_NATIVE.' }
    }

    It 'serves the generated catalog over MCP stdio' {
        $PSNativeCommandUseErrorActionPreference = $false
        & $python -I (Join-Path $PSScriptRoot 'PublishedCatalogMcp.test.py') --synthetic-only $native | Out-Null
        $LASTEXITCODE | Should -Be 0
    }

    It 'reports redacted MCP startup errors for missing and invalid evidence' {
        $PSNativeCommandUseErrorActionPreference = $false
        & $python -I (Join-Path $PSScriptRoot 'PublishedCatalogMcpStartup.test.py') $native | Out-Null
        $LASTEXITCODE | Should -Be 0
    }
}
