#Requires -Version 7.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RequestPath
)

$ErrorActionPreference = 'Stop'
$PSDefaultParameterValues = @{Disabled = $true}
$DebugPreference = $VerbosePreference = $ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest

function Get-LabDependencyTreeHash {
    param([Parameter(Mandatory)][string]$Root)
    $full = [IO.Path]::GetFullPath($Root)
    if (-not [IO.Directory]::Exists($full)) { throw 'Dependency directory is unavailable.' }
    $prefix = $full.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    $map = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($file in Get-ChildItem -LiteralPath $full -Recurse -File -Force) {
        $name = $file.FullName
        if (-not $name.StartsWith($prefix, [StringComparison]::Ordinal)) { throw 'Dependency file escaped its root.' }
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked dependency files are refused.' }
        $relative = [IO.Path]::GetRelativePath($full, $name).Replace([IO.Path]::DirectorySeparatorChar, '/')
        if ($relative -match '(^|/)\.git(/|$)') { continue }
        $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($name))).ToLowerInvariant()
        if (-not $map.TryAdd($relative, $hash)) { throw 'Duplicate dependency path.' }
    }
    $paths = [string[]]@($map.Keys)
    [Array]::Sort($paths, [StringComparer]::Ordinal)
    $builder = [Text.StringBuilder]::new()
    try {
        foreach ($path in $paths) {
            [void]$builder.Append($path).Append([char]0).Append($map[$path]).Append("`n")
        }
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
            [Text.Encoding]::UTF8.GetBytes($builder.ToString()))).ToLowerInvariant()
    } finally { [void]$builder.Clear() }
}

function Assert-LabDependency {
    param($Lock, [string]$Name, [string]$ManifestPath)
    if ($Lock['format'] -cne 'TokenForgeLabAuthDependencies' -or $Lock['schemaVersion'] -ne 1 -or
        $Lock['dependencies'] -isnot [Collections.IDictionary]) {
        throw 'Unexpected dependency lock.'
    }
    $dependency = $Lock['dependencies'][$Name]
    if ($dependency -isnot [Collections.IDictionary] -or
        [string]$dependency['source'] -cnotmatch '^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' -or
        [string]$dependency['commit'] -cnotmatch '^[0-9a-f]{40}$' -or
        [string]$dependency['treeSha256'] -cnotmatch '^[0-9a-f]{64}$') {
        throw 'Invalid dependency pin.'
    }
    $root = Split-Path -Parent ([IO.Path]::GetFullPath($ManifestPath))
    if ((Get-LabDependencyTreeHash $root) -cne $dependency['treeSha256']) {
        throw 'Lab authentication dependency does not match its pinned tree.'
    }
}

$session = $token = $null
$phase = 'Configuration'
try {
    $request = Get-Content -LiteralPath $RequestPath -Raw | ConvertFrom-Json -AsHashtable
    $config = $request['config']
    $ids = $request['appIds']
    if (-not $IsLinux -or $ids -isnot [array] -or $ids.Count -lt 1 -or $ids.Count -gt 10) {
        throw 'Expected a bounded Linux lookup batch.'
    }
    $guidPattern = '\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z'
    $tenant = [string]$config['tenantId']
    $client = [string]$config['clientId']
    $principalName = [string]$config['principalName']
    $principalId = if ($config.Contains('principalId')) { [string]$config['principalId'] } else { $null }
    $configurationIds = @($tenant, $client)
    if ($principalId) { $configurationIds += $principalId }
    if ($principalName -cnotmatch '\A[^@\s]{1,160}@[^@\s]{1,159}\z' -or
        ($principalId -and $principalId -cnotmatch $guidPattern)) {
        throw 'Configure the approved sign-in name and optional object ID.'
    }
    foreach ($id in ($configurationIds + @($ids))) {
        if ($id -isnot [string] -or $id -cnotmatch $guidPattern -or [guid]$id -eq [guid]::Empty) {
            throw 'Expected canonical nonzero GUIDs.'
        }
    }
    if (@($ids | Select-Object -Unique).Count -ne $ids.Count) { throw 'Duplicate AppId.' }
    foreach ($key in @('modulePath', 'passkeyPath', 'portalModulePath', 'dependencyLockPath')) {
        if ($config[$key] -isnot [string] -or -not [IO.Path]::IsPathFullyQualified($config[$key])) {
            throw 'Expected an absolute installation or credential path.'
        }
    }
    $redirect = [uri]$config['redirectUri']
    if ($redirect.AbsoluteUri -cne 'https://login.microsoftonline.com/common/oauth2/nativeclient') {
        throw 'Expected the registered Microsoft native client callback.'
    }
    $lock = Get-Content -LiteralPath $config['dependencyLockPath'] -Raw | ConvertFrom-Json -AsHashtable
    Assert-LabDependency $lock 'M365Internals' $config['portalModulePath']
    $module = Import-Module -Name $config['modulePath'] -PassThru -WarningAction SilentlyContinue
    $portal = Import-Module -Name $config['portalModulePath'] -PassThru -WarningAction SilentlyContinue
    if ($module -isnot [Management.Automation.PSModuleInfo] -or
        $portal -isnot [Management.Automation.PSModuleInfo]) {
        throw 'An authentication dependency could not be loaded.'
    }
    $resource = 'https://graph.microsoft.com'
    $scopes = @('User.Read', 'Application.Read.All')
    $phase = 'PasskeyAuthentication'
    $session = & $portal {
        param($path)
        Invoke-M365PasskeyAuthentication -KeyFilePath $path
    } $config['passkeyPath'] 3>$null 4>$null 5>$null 6>$null
    if ($session -isnot [Microsoft.PowerShell.Commands.WebRequestSession]) {
        throw 'Portal sign-in did not return a web session.'
    }
    $phase = 'GraphAuthorization'
    $plan = [TokenForge.Core.V0180.OAuthRequest]::new()
    $plan.ClientId = $client
    $plan.Tenant = $tenant
    $plan.RedirectUri = $redirect.AbsoluteUri
    $plan.ResourceId = '00000003-0000-0000-c000-000000000000'
    $plan.ResourceUri = $resource
    $plan.Scopes = $scopes
    $plan.OAuthScopes = @($scopes | ForEach-Object { "$resource/$_" })
    $cookie = $session.Cookies.GetCookies([uri]'https://login.microsoftonline.com/')['ESTSAUTHPERSISTENT']
    if (-not $cookie -or -not $cookie.Secure -or $cookie.Expired -or -not $cookie.Value) {
        throw 'Expected an active identity session.'
    }
    $secret = ConvertTo-SecureString $cookie.Value -AsPlainText -Force
    try {
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect = $false
        # The authorize endpoint needs the portal's full session cookie jar.
        $handler.CookieContainer = $session.Cookies
        $transport = [Net.Http.HttpClient]::new($handler)
        try {
            $transport.Timeout = [TimeSpan]::FromSeconds(30)
            $transport.DefaultRequestHeaders.UserAgent.ParseAdd($session.UserAgent)
            $exchange = [Func[Net.Http.HttpClient, uri, Collections.Generic.Dictionary[string,string], string, TokenForge.Core.V0180.OAuthHttpResponse]]{
                param($unused, $uri, $fields, $origin)
                [TokenForge.Core.V0180.OAuthTransport]::Send($transport, $uri, $fields, $origin)
            }
            $token = [TokenForge.Core.V0180.OAuthTransport]::AcquireForAdapter(
                $plan, 'Cookie', $secret, $null, $null, $cookie.Name, $exchange)
        } finally { $transport.Dispose() }
    } finally { $secret.Dispose() }
    $phase = 'IdentityBinding'
    $result = & $module {
        param($config, $ids, $token, $resource, $scopes, $principalId, $guidPattern)
        $tenant = [string]$config['tenantId']
        $principalName = [string]$config['principalName']
        $payload = ConvertFrom-TokenForgeJwtPayload -AccessToken $token.AccessToken
        if ($payload -isnot [Collections.IDictionary]) { throw 'Graph credential payload is unreadable.' }
        $granted = @(([string]$payload['scp']).Split(' ', [StringSplitOptions]::RemoveEmptyEntries))
        $protocol = @('openid', 'profile', 'email', 'offline_access')
        $principal = [string]$payload['oid']
        $tokenClient = [string]($payload['appid'] ?? $payload['azp'])
        $audience = [string]$payload['aud']
        if ([string]$payload['tid'] -cne $tenant -or
            $tokenClient -cne $config['clientId'] -or
            $audience -cnotin @($resource, "$resource/", '00000003-0000-0000-c000-000000000000') -or
            $principal -cnotmatch $guidPattern -or [guid]$principal -eq [guid]::Empty -or
            ($principalId -and $principal -cne $principalId) -or
            @($granted | Where-Object { $_ -cnotin $scopes -and $_ -cnotin $protocol }).Count -ne 0 -or
            'Application.Read.All' -cnotin $granted -or 'User.Read' -cnotin $granted) {
            throw 'Graph credential does not match the configured read-only identity.'
        }
        $me = Invoke-TokenForgeGraph -AccessToken $token.AccessToken -Uri 'https://graph.microsoft.com/v1.0/me?$select=id,userPrincipalName'
        if ($me -isnot [Collections.IDictionary] -or
            [string]$me['id'] -cne $principal -or
            [string]$me['userPrincipalName'] -ine $principalName) {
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
    } $config $ids $token $resource $scopes $principalId $guidPattern
    $result | ConvertTo-Json -Depth 6 -Compress
} catch {
    [Console]::Error.WriteLine("Lab AppId verification stopped during $phase. Details suppressed.")
    $safe = [regex]::Match([string]$_.Exception.Message, '\bAADSTS[0-9]{4,9}\b')
    if ($safe.Success) { [Console]::Error.WriteLine($safe.Value) }
    exit 1
} finally {
    if ($token) { $token.Dispose() }
    if ($session) { $session.Dispose() }
}
