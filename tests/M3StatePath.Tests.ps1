Describe 'Scoped-token CLI state database selection' {
    BeforeAll {
        $native = if ($IsWindows) { 'tokenforge.exe' } else { 'tokenforge' }
        $root = if ($env:TOKENFORGE_M3_PACKAGE) { $env:TOKENFORGE_M3_PACKAGE } else { "$PSScriptRoot/.." }
        Import-Module (Join-Path $root 'src/TokenForge/TokenForge.psd1') -Force
        $cli = Join-Path $root 'scripts/Invoke-TokenForge.ps1'
        $sqliteClient = '11111111-1111-1111-1111-111111111111'
        $jsonClient = '22222222-2222-2222-2222-222222222222'
        $resource = '00000003-0000-0000-c000-000000000000'
        $tenant = 'a' * 64
        $principal = 'b' * 64
        $catalog = 'c' * 64

        function Write-ScopeFixture($Path, $Client) {
            $database = New-TokenForgeScopeDatabase
            $database.Observations = @([pscustomobject]@{
                ClientId = $Client; ResourceId = $resource; ObservedAt = $now
                TenantFingerprint = $tenant; PrincipalFingerprint = $principal
                Outcome = 'Succeeded'; NamespaceVerification = 'Matched'; RequestVerification = 'Matched'
                ScpScopes = @('User.Read'); Protocol = 'OAuth2V2Pkce'; Spa = $false
            })
            $database | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Path
        }
    }

    BeforeEach {
        $state = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        $null = New-Item -ItemType Directory $state
        if (-not $IsWindows) { [IO.File]::SetUnixFileMode($state, 'UserRead,UserWrite,UserExecute') }
        $now = [DateTimeOffset]::UtcNow.ToString('o')
        @{
            CapturedAt = $now; TenantFingerprint = $tenant; PrincipalFingerprint = $principal
            DiscoveryCatalogHash = $catalog; GrantEnumeration = 'Complete'; TenantGrants = @()
            Applications = @(foreach ($id in $sqliteClient, $jsonClient, $resource) {
                @{
                    AppId = $id; Name = 'Synthetic'; Registration = 'Present'; Ownership = 'VerifiedMicrosoftOwner'
                    AccountEnabled = $true; RedirectUris = @('http://localhost')
                    PublishedGrants = @(); DelegatedScopeDefinitions = @()
                }
            })
        } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $state inventory.json)
        @{ FetchedAt = $now; CatalogContentSha256 = $catalog } |
            ConvertTo-Json | Set-Content -LiteralPath (Join-Path $state discovery.json)
        $assessment = Join-Path $state assessment.json
        @{ SchemaVersion = 1; Checks = @(@{
            Id = 'profile'; ResourceId = $resource; Scopes = @('User.Read')
            ApiUri = 'https://graph.microsoft.com/v1.0/me'; Roles = @(); Licensing = @()
            Reference = 'https://example.test/reference'
        }) } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $assessment

        # Retain the imported module and intercept the only action that could issue a token.
        Mock Import-Module {} -ParameterFilter { ($Name -replace '\\','/') -like '*/src/TokenForge/TokenForge.psd1' }
        Mock Get-TokenForgeScopedToken { $Database.Observations.ClientId }
    }

    It 'reads the expected database with <layout>' -TestCases @(
        @{ layout = 'JSON only'; sqlite = $false; json = $true; override = $false }
        @{ layout = 'SQLite only'; sqlite = $true; json = $false; override = $false }
        @{ layout = 'both files'; sqlite = $true; json = $true; override = $false }
        @{ layout = 'an explicit override'; sqlite = $true; json = $true; override = $true }
    ) {
        if ($sqlite -and -not (Test-Path -LiteralPath (Join-Path $root $native) -PathType Leaf)) {
            Set-ItResult -Skipped -Because 'A native executable beside the package is required.'
            return
        }
        if ($sqlite) {
            $seed = Join-Path $state seed.json
            Write-ScopeFixture $seed $sqliteClient
            if (-not $IsWindows) { [IO.File]::SetUnixFileMode($seed, 'UserRead,UserWrite') }
            (Import-TokenForgeScopeDatabase -Path (Join-Path $state scopes.sqlite) -InputPath $seed).Imported | Should -Be 1
            Remove-Item -LiteralPath $seed
        }
        if ($json) {
            $legacyClient = if ($override) { $sqliteClient } else { $jsonClient }
            Write-ScopeFixture (Join-Path $state scopes.json) $legacyClient
        }
        $options = @{ StatePath = $state }
        if ($override) {
            $options.DatabasePath = Join-Path $state 'override[1].json'
            Write-ScopeFixture $options.DatabasePath $jsonClient
        }
        $expected = if ($sqlite -and -not $override) { $sqliteClient } else { $jsonClient }
        $other = if ($expected -eq $sqliteClient) { $jsonClient } else { $sqliteClient }

        & $cli @options -Action Token -ResourceId $resource -Scope User.Read | Should -BeExactly $expected
        Should -Invoke Get-TokenForgeScopedToken -Times 1 -Exactly

        $options.PrincipalFingerprint = $principal
        $candidates = & $cli @options -Action Candidates -ResourceId $resource -Scope User.Read
        ($candidates | Where-Object ObservationStatus -eq FreshCoverage).ClientId | Should -BeExactly $expected
        (& $cli @options -Action Plan -ManifestPath $assessment).Checks.BestClientId | Should -BeExactly $expected
        $report = & $cli @options -Action Maintain
        $report.ProbeQueue.ClientId | Should -Contain $other
        $report.ProbeQueue.ClientId | Should -Not -Contain $expected
    }
}
