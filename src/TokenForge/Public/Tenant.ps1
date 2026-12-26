function Get-TokenForgeTenantInventory {
    <#
    .SYNOPSIS
    Enumerate tenant Microsoft-owned service principals and configured delegated grants.
    .DESCRIPTION
    Returns public app IDs and tenant/user fingerprints by default. IncludeDirectoryObjects
    retains a private service-principal object mapping for offline resolution; never publish it.
    Published owner information is kept separate from ownership verified through Graph.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][securestring]$GraphToken, [Parameter(Mandatory)]$Discovery, [switch]$SkipGrants,
        [switch]$IncludeDirectoryObjects)
    $payload = ConvertFrom-TokenForgeJwtPayload -AccessToken $GraphToken
    if (-not $payload -or -not $payload['tid']) { throw 'A readable Graph token with a tenant claim is required to namespace tenant evidence.' }
    $tenantFingerprint = Get-TokenForgeFingerprint -Value ([string]$payload['tid'])
    $principal = [string]$payload['oid']
    $principalFingerprint = if ($principal) { Get-TokenForgeFingerprint -Value "$($payload['tid'])/$principal" } else { $null }
    $select = 'id,appId,displayName,servicePrincipalType,loginUrl,logoutUrl,homepage,appOwnerOrganizationId,accountEnabled,replyUrls,oauth2PermissionScopes,appRoles,servicePrincipalNames,appRoleAssignmentRequired,signInAudience,preferredSingleSignOnMode'
    $inventoryQuery="https://graph.microsoft.com/v1.0/servicePrincipals?`$select=$select&`$top=999"
    $grantQuery='https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$select=clientId,resourceId,scope,consentType,principalId&$top=999'
    $all = Get-TokenForgeGraphCollection -AccessToken $GraphToken -Uri $inventoryQuery
    $objects = @{}; $byApp = @{}
    foreach ($sp in $all) { $objects[[string]$sp['id']] = $sp; $byApp[[string]$sp['appId']] = $sp }
    $grants = @(); $grantStatus = 'Skipped'
    if (-not $SkipGrants) {
        try {
            $rawGrants = Get-TokenForgeGraphCollection -AccessToken $GraphToken -Uri $grantQuery
            $grants = @(foreach ($grant in $rawGrants) {
                $client = $objects[[string]$grant['clientId']]; $resource = $objects[[string]$grant['resourceId']]
                if (-not $client -or -not $resource -or $client['appOwnerOrganizationId'] -notin $script:MicrosoftOwnerTenants -or $resource['appOwnerOrganizationId'] -notin $script:MicrosoftOwnerTenants) { continue }
                [pscustomobject]@{
                    ClientId = [string]$client['appId']; ResourceId = [string]$resource['appId']
                    Scopes = @(([string]$grant['scope']) -split '\s+' | Where-Object { $_ } | Sort-Object -Unique -CaseSensitive)
                    PrincipalFingerprint = if ($grant['consentType'] -eq 'Principal' -and $grant['principalId']) { Get-TokenForgeFingerprint -Value "$($payload['tid'])/$($grant['principalId'])" } else { $null }
                    ConsentType = [string]$grant['consentType']
                    AppliesToCurrentPrincipal = $grant['consentType'] -eq 'AllPrincipals' -or ($principal -and $grant['principalId'] -eq $principal)
                    Evidence = 'TenantConfiguredGrant'
                }
            })
            $grantStatus = 'Complete'
        } catch {
            # Only the definitive Graph permission denial is optional. Preserve typed
            # budget stops and transport uncertainty, including failures on later pages.
            if ($_.Exception.Message -cnotmatch '^Graph request failed \(HTTP 403\)(; response details suppressed\.)?\z') { throw }
            $grantStatus = 'Forbidden'
        }
    }
    $candidates = @{}; foreach ($app in $Discovery.Applications) { $candidates[$app.AppId] = $app }
    foreach ($sp in $all) {
        if ($sp['appOwnerOrganizationId'] -in $script:MicrosoftOwnerTenants -and -not $candidates.ContainsKey([string]$sp['appId'])) {
            $id = [string]$sp['appId']
            $candidates[$id] = [pscustomobject]@{ AppId = $id; Name = $id; Sources = @([pscustomobject]@{ Name = 'TenantDiscovery'; Evidence = 'VerifiedMicrosoftOwner' }); PublicClient = $null; Foci = $null; RedirectUris = @(); PreferredRedirectUri = ''; Grants = @(); OwnerTenantId = [string]$sp['appOwnerOrganizationId']; Ownership = 'VerifiedMicrosoftOwner'; IsResourceCandidate = $false; IdentifierUris = @() }
        }
    }
    $apps = foreach ($id in $candidates.Keys) {
        $candidate = $candidates[$id]; $sp = $byApp[$id]
        $verified = $sp -and $sp['appOwnerOrganizationId'] -in $script:MicrosoftOwnerTenants
        $redirects = @($candidate.RedirectUris)
        if ($verified) { $redirects = @(@($sp['replyUrls']) + $redirects | Where-Object { $_ -is [string] -and $_ } | Sort-Object -Unique -CaseSensitive) }
        $definitions = @()
        if ($verified) {
            $definitions = @(foreach ($scope in @($sp['oauth2PermissionScopes'])) {
                if ($scope['value']) { [pscustomobject]@{ Id = $scope['id']; Value = [string]$scope['value']; Enabled = $scope['isEnabled'] -eq $true; ConsentType = [string]$scope['type']; AdminConsentDisplayName = $scope['adminConsentDisplayName']; AdminConsentDescription = $scope['adminConsentDescription']; UserConsentDisplayName = $scope['userConsentDisplayName']; UserConsentDescription = $scope['userConsentDescription'] } }
            })
        }
        [pscustomobject]@{
            AppId = $id; Name = if($verified -and $sp['displayName']){[string]$sp['displayName']}else{$candidate.Name}; PublishedName = $candidate.Name; Sources = $candidate.Sources
            ServicePrincipalType = if($verified){[string]$sp['servicePrincipalType']}else{$null}
            PreferredSingleSignOnMode = if($verified){[string]$sp['preferredSingleSignOnMode']}else{$null}
            LoginUrl = if($verified){[string]$sp['loginUrl']}else{$null}; LogoutUrl = if($verified){[string]$sp['logoutUrl']}else{$null}; Homepage = if($verified){[string]$sp['homepage']}else{$null}
            Registration = if (-not $sp) { 'Missing' } elseif ($verified) { 'Present' } else { 'OwnerMismatch' }
            Ownership = if ($verified) { 'VerifiedMicrosoftOwner' } else { $candidate.Ownership }
            OwnerTenantId = if ($verified) { [string]$sp['appOwnerOrganizationId'] } else { $candidate.OwnerTenantId }
            AccountEnabled = if ($sp) { $sp['accountEnabled'] -eq $true } else { $null }
            AssignmentRequired = if ($sp) { $sp['appRoleAssignmentRequired'] -eq $true } else { $null }
            SignInAudience = if ($verified) { [string]$sp['signInAudience'] } else { $null }
            PublicClient = $candidate.PublicClient; Foci = $candidate.Foci
            RedirectUris = $redirects; TenantRedirectUris = @(if ($verified) { @($sp['replyUrls']) }); PreferredRedirectUri = $candidate.PreferredRedirectUri
            PublishedGrants = $candidate.Grants; DelegatedScopeDefinitions = $definitions
            AppRoleDefinitions = @(if($verified){
                foreach($role in @($sp['appRoles'])){
                    if(-not $role -or -not $role['value']){continue}
                    $origin=if($role['origin'] -cin @('Application','ServicePrincipal')){[string]$role['origin']}else{'Unknown'}
                    [pscustomobject]@{
                        Id=[string]$role['id'];Value=[string]$role['value']
                        DisplayName=[string]$role['displayName'];Description=[string]$role['description']
                        AllowedMemberTypes=@($role['allowedMemberTypes']);Enabled=$role['isEnabled'] -eq $true
                        Origin=$origin
                    }
                }
            })
            IdentifierUris = @(@($candidate.IdentifierUris) + @(if ($verified) { $sp['servicePrincipalNames'] }) | Where-Object { $_ -is [string] -and $_ } | Sort-Object -Unique -CaseSensitive)
            IsResourceCandidate = $candidate.IsResourceCandidate -or $definitions.Count -gt 0
        }
    }
    [pscustomobject]@{
        SchemaVersion = 1; CapturedAt = [DateTimeOffset]::UtcNow.ToString('o')
        TenantFingerprint = $tenantFingerprint; PrincipalFingerprint = $principalFingerprint
        TotalTenantServicePrincipalCount = @($all).Count
        VerifiedMicrosoftServicePrincipalCount = @($all | Where-Object { $_['appOwnerOrganizationId'] -in $script:MicrosoftOwnerTenants }).Count
        GrantEnumeration = $grantStatus; Applications = @($apps | Sort-Object AppId); TenantGrants = $grants
        # Opt-in private mapping only. Object IDs never become application IDs.
        DirectoryObjects = @(if($IncludeDirectoryObjects){foreach($sp in $all){
            [pscustomobject]@{
                AppId=[string]$sp['appId'];ServicePrincipalObjectId=[string]$sp['id']
                Ownership=if($sp['appOwnerOrganizationId'] -in $script:MicrosoftOwnerTenants){'VerifiedMicrosoftOwner'}else{'DirectoryObservedOwnerNotVerifiedMicrosoft'}
                ServicePrincipalType=[string]$sp['servicePrincipalType']
                IdentifierUris=@($sp['servicePrincipalNames']|Where-Object {$_ -is [string] -and $_}|Sort-Object -Unique -CaseSensitive)
                Evidence='PrivateDirectoryObjectMapping'
            }
        }})
        DiscoveryCatalogHash = $Discovery.CatalogContentSha256
        # Receipt describes the unchanged queries and local visible-edge projection; no additional request.
        EvidenceCoverage = [pscustomobject]@{SchemaVersion=1;InventoryQueryFingerprint=(Get-TokenForgeFingerprint ($inventoryQuery+$(if($IncludeDirectoryObjects){'|private-object-map/v2|'}else{'|projection/v1|'})+($script:MicrosoftOwnerTenants -join ',')));GrantQueryFingerprint=(Get-TokenForgeFingerprint ($grantQuery+'|aggregate-visible-Microsoft-edges/v1|'+($script:MicrosoftOwnerTenants -join ',')))}
    }
}

function Register-TokenForgeApplication {
    <#
    .SYNOPSIS
    Ensure a discovered Microsoft application has a tenant service principal; do not grant permissions.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param([Parameter(Mandatory)][securestring]$GraphToken, [Parameter(Mandatory)]$Application, [switch]$ResolvePublishedCandidate, [switch]$ResolveDocumentationCandidate, [switch]$ResolveSignInCandidate)
    $id = [guid]::Empty
    if (-not [guid]::TryParse([string]$Application.AppId,[ref]$id)) { throw 'Invalid application ID.' }
    $uri = "https://graph.microsoft.com/v1.0/servicePrincipals(appId='$id')"
    $existing = Invoke-TokenForgeGraph -AccessToken $GraphToken -Uri $uri -AllowNotFound
    if ($existing) {
        if ($existing['appOwnerOrganizationId'] -notin $script:MicrosoftOwnerTenants) { throw 'Existing service principal is not verified as Microsoft-owned.' }
        return [pscustomobject]@{ AppId = $id.ToString(); Outcome = 'AlreadyPresent'; Ownership = 'VerifiedMicrosoftOwner' }
    }
    # A caller-provided display name is never sufficient evidence to create an application.
    $publishedOwner = $Application.OwnerTenantId -in $script:MicrosoftOwnerTenants -and $Application.Ownership -in @('PublishedMicrosoftOwner','VerifiedMicrosoftOwner')
    $sources=if($Application -is [Collections.IDictionary]){$Application['Sources']}elseif($Application.PSObject.Properties['Sources']){$Application.Sources}else{@()}
    $publishedCandidate = $ResolvePublishedCandidate -and @($sources | Where-Object { $_.Evidence -in @('PublishedMetadata','PublishedResource','PublishedGraph','PublishedLearn','PublishedGitHub') }).Count -gt 0
    # EntraDocs comes from a general known-GUID dictionary, not an application registry.
    $documentationCandidate = $ResolveDocumentationCandidate -and @($sources | Where-Object { $_.Evidence -eq 'PublishedEntraDocs' }).Count -gt 0
    $signInCandidate = $ResolveSignInCandidate -and @($sources | Where-Object {$_.Evidence -eq 'ObservedSignInNotOwnership'}).Count -gt 0
    if (-not $publishedOwner -and -not $publishedCandidate -and -not $documentationCandidate -and -not $signInCandidate) { throw 'Creation requires published Microsoft ownership evidence, or explicit resolution of a published, documentation, or sign-in candidate.' }
    if (-not $PSCmdlet.ShouldProcess($id.ToString(), 'Create Microsoft application service principal without granting consent')) {
        return [pscustomobject]@{ AppId = $id.ToString(); Outcome = 'NotCreated'; Ownership = $Application.Ownership }
    }
    try { $created = Invoke-TokenForgeGraph -AccessToken $GraphToken -Uri 'https://graph.microsoft.com/v1.0/servicePrincipals' -Method POST -Body @{ appId = $id.ToString() } }
    catch {
        $failureStatus = [regex]::Match($_.Exception.Message,'\bHTTP ([0-9]{3})\b').Groups[1].Value
        # Concurrent creation may race; only verified existing state can turn failure into success.
        $existing = Invoke-TokenForgeGraph -AccessToken $GraphToken -Uri $uri -AllowNotFound
        if ($existing -and $existing['appOwnerOrganizationId'] -in $script:MicrosoftOwnerTenants) { return [pscustomobject]@{ AppId = $id.ToString(); Outcome = 'AlreadyPresent'; Ownership = 'VerifiedMicrosoftOwner' } }
        if($existing){
            $failure=[InvalidOperationException]::new('Creation failed and reconciliation found an unverified principal; registration stopped for manual cleanup verification.')
            $failure.Data['TokenForgeOutcome']='CleanupRequired'
            throw $failure
        }
        if ($failureStatus) { throw "Service principal creation failed (HTTP $failureStatus); no consent was granted." }
        throw 'Service principal creation failed; no consent was granted.'
    }
    if ($created -isnot [Collections.IDictionary] -or $created['appId'] -ne $id.ToString()) {
        $failure = [InvalidOperationException]::new('Creation response did not identify the requested application; registration stopped for manual cleanup verification.')
        $failure.Data['TokenForgeOutcome'] = 'CleanupRequired'
        throw $failure
    }
    if ($created['appOwnerOrganizationId'] -notin $script:MicrosoftOwnerTenants) {
        try {
            $objectId = [guid]::Empty
            if (-not [guid]::TryParse([string]$created['id'],[ref]$objectId)) { throw 'No valid creation object ID.' }
            $null = Invoke-TokenForgeGraph -AccessToken $GraphToken -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$objectId" -Method DELETE
        } catch {
            $failure = [InvalidOperationException]::new('Created service principal failed Microsoft ownership verification and cleanup failed; registration must stop. Inspect the public application ID in the checkpoint.')
            $failure.Data['TokenForgeOutcome'] = 'CleanupRequired'
            throw $failure
        }
        $failure = [InvalidOperationException]::new('Created service principal failed ownership verification and was removed.')
        $failure.Data['TokenForgeOutcome'] = 'OwnerRejected'
        throw $failure
    }
    [pscustomobject]@{ AppId = $id.ToString(); Outcome = 'Created'; Ownership = 'VerifiedMicrosoftOwner' }
}
