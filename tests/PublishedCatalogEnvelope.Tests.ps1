Describe 'PowerShell published catalog success envelope' -Skip:(-not $IsLinux) {
    BeforeAll {
        . (Join-Path $PSScriptRoot '../src/TokenForge/Private/NativeEvidence.ps1')
        $revision = 'a' * 40
        $stub = Join-Path $TestDrive 'catalog-stub'
        $failure = 'Native published catalog query failed. Check the executable, snapshot files, revision, trusted manifest and query options. Details suppressed.'

        . (Join-Path $PSScriptRoot '../src/TokenForge/Public/ApplicationEvidence.ps1')
        $app = 'abcdef00-0000-0000-0000-000000000001'
        $resource = 'abcdef00-0000-0000-0000-000000000002'
        $catalog = @{ NativeExecutablePath = $stub; SnapshotPath = $TestDrive; CatalogRevision = $revision }

        function Set-StubResult($Envelope) {
            $json = ConvertTo-Json -InputObject $Envelope -Depth 16 -Compress
            Set-Content -LiteralPath $stub -Value ("#!/bin/sh", "cat <<'JSON'", $json, 'JSON')
            [IO.File]::SetUnixFileMode($stub, 'UserRead, UserWrite, UserExecute')
        }

        function Invoke-StubCatalog($Version, $Count, $Applications) {
            $json = '{"SchemaVersion":' + $Version + ',"CatalogRevision":"' + $revision +
                '","Count":' + $Count + ',"Applications":' + $Applications + '}'
            Set-Content -LiteralPath $stub -Value ("#!/bin/sh", "cat <<'JSON'", $json, 'JSON')
            [IO.File]::SetUnixFileMode($stub, 'UserRead, UserWrite, UserExecute')
            Invoke-TokenForgePublishedCatalog -NativeExecutablePath $stub -ArgumentList @('catalog', 'search') -CatalogRevision $revision
        }
    }

    It 'exposes only recognized check reasons and drains oversized diagnostics' {
        $raw = '{"SchemaVersion":1,"Succeeded":false,"Code":"OperationFailed","Reason":"MissingCatalogInput","Message":"private"}'
        foreach ($case in @(
            @{ Text = $raw; Expected = 'MissingCatalogInput' }
            # The stub's here-document adds one LF.
            @{ Text = $raw.PadRight(4095); Expected = 'MissingCatalogInput' }
            @{ Text = $raw.PadRight(4096) }
            @{ Text = $raw.Replace('Missing','Invalid'); Expected = 'InvalidCatalogInput' }
            @{ Text = $raw.Replace('Missing','private') }
            @{ Text = $raw.Replace('false','0') }
            @{ Text = '{"Reason":"InvalidCatalogInput",' + $raw.Substring(1) }
            @{ Text = $raw.PadRight(1000000) }
            @{ Text = 'private' }
        )) {
            Set-Content -LiteralPath $stub -Value ("#!/bin/sh", "cat >&2 <<'JSON'", $case.Text, 'JSON', 'exit 1')
            [IO.File]::SetUnixFileMode($stub, 'UserRead, UserWrite, UserExecute')
            $caught = { Find-TokenForgeApplicationEvidence @catalog -Check } | Should -Throw -PassThru
            $caught.Exception.Message | Should -BeExactly $failure
            $caught.Exception.Data['Code'] | Should -BeExactly 'OperationFailed'
            $caught.Exception.Data['Reason'] | Should -BeExactly $case['Expected']
        }
    }

    It 'omits the reason when an earlier converter can only discard stderr' {
        $helper = Join-Path $PSScriptRoot '../src/TokenForge/Private/NativeEvidence.ps1'
        $result = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -Command {
            param($Helper)
            Add-Type 'namespace TokenForge.Core { public static class PublishedJsonConverter {} }'
            . $Helper
            try {
                Invoke-TokenForgePublishedCatalog -NativeExecutablePath /bin/false -ArgumentList @('catalog','check') -Check
            } catch {
                if (!$_.Exception.Data.Contains('Reason')) { $_.Exception.Data['Code'] }
            }
        } -args $helper
        $result | Should -BeExactly 'OperationFailed'
    }

    It 'checks partition counts and trust flags for the requested inputs' {
        $summary = @{
            SchemaVersion = 1; Succeeded = $true; CatalogRevision = $revision; ManifestValidated = $false
            VerifiedApplicationCount = 3; NonVerifiedApplicationCount = 0; ScopeEvidenceLoaded = $false
        }
        Set-StubResult $summary
        (Find-TokenForgeApplicationEvidence @catalog -Check).VerifiedApplicationCount | Should -Be 3
        { Find-TokenForgeApplicationEvidence @catalog -Check -TrustedManifestPath pins } |
            Should -Throw -ExpectedMessage $failure
        foreach ($change in @(
            @{ SchemaVersion = 2 }, @{ Succeeded = 1 }, @{ Succeeded = $false }, @{ CatalogRevision = @($revision) },
            @{ ManifestValidated = 0 }, @{ ScopeEvidenceLoaded = $true }, @{ NonVerifiedApplicationCount = $null },
            @{ VerifiedApplicationCount = -1 }, @{ VerifiedApplicationCount = 2147483648L },
            @{ NonVerifiedApplicationCount = '0' }, @{ NonVerifiedApplicationCount = $false }, @{ Extra = 1 }
        )) {
            $invalid = $summary.Clone()
            foreach ($key in $change.Keys) { $invalid[$key] = $change[$key] }
            Set-StubResult $invalid
            { Find-TokenForgeApplicationEvidence @catalog -Check } | Should -Throw -ExpectedMessage $failure
        }
        $summary.ManifestValidated = $summary.ScopeEvidenceLoaded = $true
        Set-StubResult $summary
        (Find-TokenForgeApplicationEvidence @catalog -Check -TrustedManifestPath pins -PublicScopeExportPath export).ScopeEvidenceLoaded |
            Should -BeTrue
        { Find-TokenForgeApplicationEvidence @catalog -Check -PrivateScopeAuditPath audit } |
            Should -Throw -ExpectedMessage '*TrustedManifestPath*'
        { Find-TokenForgeApplicationEvidence @catalog -Check -TrustedManifestPath pins -PrivateScopeAuditPath audit -PublicScopeExportPath export } |
            Should -Throw -ExpectedMessage '*exactly one*'
        { Find-TokenForgeApplicationEvidence @catalog -Check -Name filter } | Should -Throw
    }

    It 'checks the example snapshot and a pinned private audit offline' -Skip:(!$env:TOKENFORGE_TEST_NATIVE) {
        $examples = Join-Path $PSScriptRoot '../docs/examples'
        $manifest = Join-Path $examples 'catalog-trusted.json'
        $pins = Get-Content -Raw -LiteralPath $manifest | ConvertFrom-Json -AsHashtable
        $options = @{
            NativeExecutablePath = $env:TOKENFORGE_TEST_NATIVE
            SnapshotPath = Join-Path $examples 'catalog'
            CatalogRevision = $pins.CatalogRevision
        }
        $plain = Find-TokenForgeApplicationEvidence @options -Check
        $plain.ManifestValidated | Should -BeFalse
        $plain.VerifiedApplicationCount | Should -Be 3
        $plain.NonVerifiedApplicationCount | Should -Be 0
        (Find-TokenForgeApplicationEvidence @options -Check -TrustedManifestPath $manifest).ManifestValidated | Should -BeTrue

        $audit = Join-Path $TestDrive 'private audit.json'
        $export = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'fixtures/publication/public-canary/scopes.json') | ConvertFrom-Json
        @{
            format = 'TokenForgeObservedClientAudit'; schemaVersion = 1; disclaimer = $export.Disclaimer
            catalog = @{
                commit = $pins.CatalogRevision; verifiedIds = @()
                sources = @(foreach ($file in $pins.Files.Keys) { @{ path = $file; sha256 = $pins.Files[$file] } })
            }
            scopeSources = @(); clients = @(); pairs = @()
            coverage = @{ clients = 0; pairs = 0; observations = 0 }
        } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $audit
        $pins.SchemaVersion = 3
        $pins.PrivateAuditSha256 = (Get-FileHash -LiteralPath $audit).Hash.ToLowerInvariant()
        $options.TrustedManifestPath = Join-Path $TestDrive 'audit pins.json'
        $pins | ConvertTo-Json | Set-Content -LiteralPath $options.TrustedManifestPath
        (Find-TokenForgeApplicationEvidence @options -Check -PrivateScopeAuditPath $audit).ScopeEvidenceLoaded | Should -BeTrue
        Add-Content -LiteralPath $audit -Value ' '
        { Find-TokenForgeApplicationEvidence @options -Check -PrivateScopeAuditPath $audit } |
            Should -Throw -ExpectedMessage $failure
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

    It 'rejects duplicate JSON properties in <Location>' -ForEach @(
        @{ Location = 'the envelope'; Value = '0,"Count":1'; Row = '{"MatchingEvidence":[]}' }
        @{ Location = 'a nested array'; Value = '1'; Row = '{"MatchingEvidence":[{"Key":1,"K\u0065y":2}]}' }
    ) {
        { Invoke-StubCatalog 1 $Value "[$Row]" } | Should -Throw -ExpectedMessage $failure
    }

    It 'preserves date strings and case-distinct JSON keys' {
        $result = Invoke-StubCatalog 1 1 '[{"MatchingEvidence":[],"Name":"2026-01-01T00:00:00Z","name":"other"}]'
        $result.Applications[0]['Name'] | Should -BeOfType [string]
        $result.Applications[0]['name'] | Should -BeExactly 'other'
    }

    It 'checks exact lookup identity and cardinality while allowing misses' {
        $hit = @{ AppId = $app; MatchingEvidence = @() }
        $result = @{ SchemaVersion = 1; CatalogRevision = $revision; Count = 0; Applications = @() }
        $invoke = {
            Set-StubResult $result
            Find-TokenForgeApplicationEvidence @catalog -Lookup -AppId $app
        }
        (& $invoke)['Count'] | Should -Be 0
        $result.Count = 1
        $result.Applications = @($hit)
        (& $invoke)['Count'] | Should -Be 1
        $result.Count = 2
        $result.Applications = @($hit, $hit)
        $invoke | Should -Throw -ExpectedMessage $failure
        $result.Count = 1
        $result.Applications = @(@{ AppId = $resource; MatchingEvidence = @() })
        $invoke | Should -Throw -ExpectedMessage $failure
        $result.Applications[0].AppId = @($app)
        $invoke | Should -Throw -ExpectedMessage $failure
    }

    It 'checks filtered search identity and total independently of page length' {
        $hit = @{ AppId = $app; MatchedNames = @() }
        $page = @{ SchemaVersion = 1; CatalogRevision = $revision; Count = 1; Applications = @($hit)
            Offset = 0; PageSize = 1; NextOffset = $null }
        $invoke = {
            Set-StubResult $page
            Find-TokenForgeApplicationEvidence @catalog -AppId $app.ToUpperInvariant() -Projection Compact -PageSize 1 -Offset $page.Offset
        }
        (& $invoke)['Count'] | Should -Be 1
        foreach ($invalid in @(
            @{ AppId = $resource; MatchedNames = @() }, @{ AppId = @($app); MatchedNames = @() },
            @{ MatchedNames = @() }
        )) {
            $page.Applications = @($invalid)
            $invoke | Should -Throw -ExpectedMessage $failure
        }
        $page.Applications = @($hit)
        $page.Count = 2
        $page.NextOffset = 1
        $invoke | Should -Throw -ExpectedMessage $failure
        $page.Offset = 2
        $page.NextOffset = $null
        $page.Applications = @()
        $invoke | Should -Throw -ExpectedMessage $failure

        $full = @{ AppId = $app; MatchingEvidence = @() }
        Set-StubResult @{ SchemaVersion = 1; CatalogRevision = $revision; Count = 2; Applications = @($full, $full) }
        { Find-TokenForgeApplicationEvidence @catalog -AppId $app } | Should -Throw -ExpectedMessage $failure
    }

    It 'rejects blank paths before invoking the native executable' {
        Set-Content -LiteralPath $stub -Value ('#!/bin/sh', 'touch "$0.started"', 'exit 1')
        [IO.File]::SetUnixFileMode($stub, 'UserRead, UserWrite, UserExecute')
        foreach ($blank in '', " `t") {
            foreach ($field in 'SnapshotPath', 'NativeExecutablePath', 'TrustedManifestPath', 'PublicScopeExportPath', 'PrivateScopeAuditPath') {
                $query = $catalog + @{ TrustedManifestPath = 'pins' }
                $query[$field] = $blank
                { Find-TokenForgeApplicationEvidence @query -Check } | Should -Throw -ExpectedMessage "*$field*"
                { Find-TokenForgeApplicationEvidence @query -ScopePairs "$app/$resource" } | Should -Throw -ExpectedMessage "*$field*"
            }
            { Find-TokenForgeApplicationEvidence -Path $blank } | Should -Throw -ExpectedMessage '*Path*'
            { Find-TokenForgeApplicationEvidence -Path ledger -ObservationPath 'first',$blank } |
                Should -Throw -ExpectedMessage '*non-blank observation path*'
        }
        Test-Path -LiteralPath "$stub.started" | Should -BeFalse
    }

    Context 'Pinned scope batch' {
        BeforeEach {
            $summary = @{ SnapshotTrust = 'manifestVerified'; LookupStatus = 'noMatchInSuppliedEvidence'
                TokenScopeStatus = 'noMatchInSuppliedExport'; TenantConsentStatus = 'consentEvidenceNotSupplied' }
            $detail = @{ SchemaVersion = 1; CatalogRevision = $revision; AppId = $app; ResourceId = $resource
                PublishedClaims = @{ SchemaVersion = 1; CatalogRevision = $revision; Count = 0; Applications = @() }
                PublicScopeExportSha256 = '9' * 64; AnonymousObservations = @(); EvidenceSummary = $summary }
            $options = @{ ScopePairs = @("$app/$resource"); TrustedManifestPath = 'manifest'; EvidenceSummary = $true }
            $invoke = {
                Set-StubResult @{ SchemaVersion = 1; CatalogRevision = $revision
                    Results = @(@{ AppId = $app; ResourceId = $resource; Result = $detail }) }
                Find-TokenForgeApplicationEvidence @catalog @options
            }
        }

        It 'validates public summary field <Field> against the result' -ForEach @(
            @{ Field = 'SnapshotTrust' }
            @{ Field = 'LookupStatus' }
            @{ Field = 'TokenScopeStatus' }
            @{ Field = 'TenantConsentStatus' }
        ) {
            $options.PublicScopeExportPath = 'export'
            (& $invoke).Results.Length | Should -Be 1
            $summary[$Field] = 'observed'
            $invoke | Should -Throw -ExpectedMessage $failure
        }

        It 'distinguishes missing pairs, grant-only pairs and token evidence' {
            $options.PrivateScopeAuditPath = 'audit'
            $detail.SchemaVersion = 2
            $detail.PublicScopeExportSha256 = $null
            $summary.TokenScopeStatus = $summary.TenantConsentStatus = 'outsideSuppliedAudit'
            $audit = @{ Sha256 = 'a' * 64; Metadata = $null; CatalogVerification = $null
                PublishedPermissionClaims = $null; TenantConsentEvidence = $null
                TokenScopeObservations = $null; ScopeSourceSha256 = @{} }
            $detail.Audit = $audit
            (& $invoke).Results.Length | Should -Be 1
            $audit.Metadata = @{}
            $audit.CatalogVerification = @{}
            (& $invoke).Results.Length | Should -Be 1
            $audit.PublishedPermissionClaims = @()
            $audit.TokenScopeObservations = @()
            $event = @{ Activity = 'Consent to application'; ObservedAt = '2026-01-01T00:00:00.0000000Z'
                ScopesBefore = $null; ScopesAfter = @('Read'); AddedScopes = $null; RemovedScopes = $null
                source = @{ kind = 'operatorReviewedTenantGrantAudit'; sha256 = '7' * 64 } }
            $audit.TenantConsentEvidence = @{ status = 'observed'; observations = @($event) }
            $summary.TokenScopeStatus = 'noMatchInSuppliedAudit'
            $summary.TenantConsentStatus = 'observed'
            $summary.LookupStatus = 'matched'
            (& $invoke).Results.Length | Should -Be 1
            $summary.LookupStatus = 'noMatchInSuppliedEvidence'
            $invoke | Should -Throw -ExpectedMessage $failure
            $summary.LookupStatus = 'matched'
            $summary.TokenScopeStatus = 'observed'
            $summary.TenantConsentStatus = 'noMatchInSuppliedAudit'
            $audit.TenantConsentEvidence = @{ status = 'unknown'; observations = @() }
            $observation = @{ ClientId = $app; ResourceId = $resource; ObservedAt = '2026-01-01T00:00:00Z'
                Scopes = @('Read'); Evidence = 'AnonymousTenantTokenObservation'; SignatureValidated = $false }
            $audit.TokenScopeObservations = @($observation + @{ SourcePath = 'source' })
            $audit.ScopeSourceSha256 = @{ source = 'B' * 64 }
            $detail.AnonymousObservations = @($observation)
            (& $invoke).Results.Length | Should -Be 1
            $badToken = $audit.TokenScopeObservations[0].Clone()
            $badToken.Scopes = @($null)
            foreach ($change in @(
                @{ TokenScopeObservations = @($badToken) },
                @{ Sha256 = 'bad' }, @{ Metadata = @() }, @{ CatalogVerification = $null },
                @{ PublishedPermissionClaims = @{} }, @{ TokenScopeObservations = @($null) },
                @{ TenantConsentEvidence = @{ status = 'observed'; observations = @() } },
                @{ ScopeSourceSha256 = @{ source = 'bad' } }, @{ ScopeSourceSha256 = @() }
            )) {
                $detail.Audit = $audit.Clone()
                foreach ($key in $change.Keys) { $detail.Audit[$key] = $change[$key] }
                $invoke | Should -Throw -ExpectedMessage $failure
            }
        }

        It 'checks the private audit even without a summary' {
            $options.PrivateScopeAuditPath = 'audit'
            $options.EvidenceSummary = $false
            $detail.Remove('EvidenceSummary')
            $detail.SchemaVersion = 2
            $detail.PublicScopeExportSha256 = $null
            $detail.Audit = @{}
            $invoke | Should -Throw -ExpectedMessage $failure
        }
    }

    It 'validates batch result identifiers and nested projections before returning any rows' {
        $id = 'abcdef00-0000-0000-0000-000000000001'
        $detail = @{ SchemaVersion = 1; CatalogRevision = $revision; Count = 1
            Applications = @(@{ AppId = $id; MatchingEvidence = @() }) }
        $envelope = @{ SchemaVersion = 1; CatalogRevision = $revision; Results = @(@{ AppId = $id; Result = $detail }) }
        $invoke = {
            Set-StubResult $envelope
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
            Set-StubResult $envelope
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
