#Requires -Version 7.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RequestPath
)

$ErrorActionPreference = 'Stop'
$PSDefaultParameterValues = @{Disabled = $true}
$DebugPreference = $VerbosePreference = $ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest

$signer = $session = $token = $null
$phase = 'Configuration'
try {
    $request = Get-Content -LiteralPath $RequestPath -Raw | ConvertFrom-Json -AsHashtable
    $config = $request['config']
    $ids = $request['appIds']
    if (-not $IsLinux -or $ids -isnot [array] -or $ids.Count -lt 1 -or $ids.Count -gt 10) {
        throw 'Expected a bounded Linux lookup batch.'
    }
    $guidPattern = '\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z'
    $configurationIds = @($config['tenantId'], $config['clientId'])
    if ($config.Contains('principalId')) { $configurationIds += $config['principalId'] }
    if ($config.Contains('principalId') -eq $config.Contains('principalName') -or
        ($config.Contains('principalName') -and $config['principalName'] -cnotmatch '\A[^@\s]{1,160}@[^@\s]{1,159}\z')) {
        throw 'Configure exactly one principal binding.'
    }
    foreach ($id in ($configurationIds + $ids)) {
        if ($id -isnot [string] -or $id -cnotmatch $guidPattern -or [guid]$id -eq [guid]::Empty) {
            throw 'Expected canonical nonzero GUIDs.'
        }
    }
    if (@($ids | Select-Object -Unique).Count -ne $ids.Count) { throw 'Duplicate AppId.' }
    foreach ($key in @('modulePath', 'passkeyPath')) {
        if ($config[$key] -isnot [string] -or -not [IO.Path]::IsPathFullyQualified($config[$key])) {
            throw 'Expected an absolute installation or credential path.'
        }
    }
    $redirect = [uri]$config['redirectUri']
    if ($redirect.AbsoluteUri -cne 'https://login.microsoftonline.com/common/oauth2/nativeclient') {
        throw 'Expected the registered Microsoft native client callback.'
    }
    $module = Import-Module -Name $config['modulePath'] -PassThru -WarningAction SilentlyContinue
    if (-not [TokenForge.Core.SoftwarePasskey]::SupportsSharedCounter) {
        throw 'The installed TokenForge runtime does not support shared passkey counters.'
    }
    $graph = '00000003-0000-0000-c000-000000000000'
    $scopes = @('User.Read', 'Application.Read.All')
    $plan = [pscustomobject]@{
        ClientId = $config['clientId']; Tenant = $config['tenantId']; RedirectUri = $redirect.AbsoluteUri
        ResourceId = $graph; ResourceUri = $graph; Scopes = $scopes
        OAuthScopes = @($scopes | ForEach-Object { "$graph/$_" }); Spa = $false; Discovery = $false
    }
    $phase = 'PasskeyAuthentication'
    $signer = [TokenForge.Core.SoftwarePasskey]::Open($config['passkeyPath'])
    $session = $signer.Authenticate([Threading.CancellationToken]::None)
    $phase = 'GraphAuthorization'
    $token = Get-TokenForgeToken -EstsAuth $session.Cookie -CookieName $session.CookieName -Request $plan -WarningAction SilentlyContinue
    $phase = 'IdentityBinding'
    $result = & $module {
        param($config, $ids, $token, $plan, $guidPattern)
        $claims = $token.TokenClaims
        $tenant = $config['tenantId']
        $payload = ConvertFrom-TokenForgeJwtPayload -AccessToken $token.AccessToken
        $principal = $payload['oid']
        if (-not $claims -or -not $claims.Readable -or -not $claims.HasDelegatedScopeClaim -or
            $claims.ClientId -cne $plan.ClientId -or
            $claims.Audience -cnotin @($plan.ResourceId, 'https://graph.microsoft.com', 'https://graph.microsoft.com/') -or
            $claims.TenantFingerprint -cne (Get-TokenForgeFingerprint $tenant) -or
            $principal -cnotmatch $guidPattern -or [guid]$principal -eq [guid]::Empty -or
            ($config.Contains('principalId') -and $principal -cne $config['principalId']) -or
            $claims.PrincipalFingerprint -cne (Get-TokenForgeFingerprint "$tenant/$principal") -or
            @($claims.Scopes | Where-Object { $_ -cnotin $plan.Scopes }).Count -ne 0 -or
            'Application.Read.All' -cnotin $claims.Scopes -or 'User.Read' -cnotin $claims.Scopes) {
            throw 'Graph credential does not match the configured read-only identity.'
        }
        $me = Invoke-TokenForgeGraph -AccessToken $token.AccessToken -Uri 'https://graph.microsoft.com/v1.0/me?$select=id,userPrincipalName'
        if ($me['id'] -cne $principal -or
            ($config.Contains('principalName') -and $me['userPrincipalName'] -ine $config['principalName'])) {
            throw 'Graph account confirmation failed.'
        }
        $rows = [Collections.Generic.List[object]]::new()
        $failure = $null
        foreach ($id in $ids) {
            try {
                $uri = 'https://graph.microsoft.com/v1.0/servicePrincipals(appId=''{0}'')?$select=appId,servicePrincipalType,appOwnerOrganizationId,signInAudience' -f $id
                $row = Invoke-TokenForgeGraph -AccessToken $token.AccessToken -Uri $uri -AllowNotFound
                $audience = $null
                if ($null -eq $row) { $outcome = 'Missing' }
                elseif ($row['appId'] -cne $id) { throw 'Graph returned a different AppId.' }
                elseif ($row['servicePrincipalType'] -ceq 'ManagedIdentity') { $outcome = 'ManagedIdentity' }
                elseif ($row['servicePrincipalType'] -cne 'Application') { $outcome = 'OtherPrincipalType' }
                elseif (-not $row['appOwnerOrganizationId']) { $outcome = 'OwnerUnavailable' }
                elseif ($row['appOwnerOrganizationId'] -cin $script:MicrosoftOwnerTenants) {
                    $outcome = 'MicrosoftOwner'
                    if ($row['signInAudience'] -cin @('AzureADMyOrg', 'AzureADMultipleOrgs',
                            'AzureADandPersonalMicrosoftAccount', 'PersonalMicrosoftAccount')) {
                        $audience = $row['signInAudience']
                    }
                } else { $outcome = 'OwnerOutsideRegistry' }
                $rows.Add(@{appId = $id; outcome = $outcome; audience = $audience})
            } catch { $failure = 'LookupFailed'; break }
        }
        @{rows = $rows.ToArray(); failure = $failure}
    } $config $ids $token $plan $guidPattern
    $result | ConvertTo-Json -Depth 6 -Compress
} catch {
    [Console]::Error.WriteLine("Lab AppId verification stopped during $phase. Details suppressed.")
    exit 1
} finally {
    if ($token) {
        if ($token.AccessToken) { $token.AccessToken.Dispose() }
        if ($token.RefreshToken) { $token.RefreshToken.Dispose() }
    }
    if ($session) { $session.Dispose() }
    if ($signer) { $signer.Dispose() }
}
