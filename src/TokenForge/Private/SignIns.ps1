function Get-TokenForgeSignInSummaryValues {
    param([string]$Field)
    switch($Field){
        ProtocolCounts {@('none','oAuth2','ropc','wsFederation','saml20','deviceCode','unknownFutureValue','authenticationTransfer','nativeAuth','implicitAccessTokenAndGetResponseMode','implicitIdTokenAndGetResponseMode','implicitAccessTokenAndPostResponseMode','implicitIdTokenAndPostResponseMode','authorizationCodeWithoutPkce','authorizationCodeWithPkce','clientCredentials','refreshTokenGrant','encryptedAuthorizeResponse','directUserGrant','kerberos','prtGrant','seamlessSso','prtBrokerBased','prtNonBrokerBased','onBehalfOf','samlOnBehalfOf','Unknown')}
        ClientTypeCounts {@('Browser','Mobile Apps and Desktop clients','Modern clients','Exchange ActiveSync','Other clients','IMAP','MAPI','SMTP','POP','Authenticated SMTP','Exchange Web Services','Unknown')}
        EventTypeCounts {@('interactiveUser','nonInteractiveUser','servicePrincipal','managedIdentity')}
        AuthenticationMethodCounts {@('SMS','Authenticator App','App Verification code','Password','FIDO','PTA','PHS','Unknown')}
        CredentialTypeCounts {@('none','clientSecret','clientAssertion','federatedIdentityCredential','managedIdentity','certificate','unknownFutureValue','Unknown')}
        IncomingTokenTypeCounts {@('none','primaryRefreshToken','saml11','saml20','unknownFutureValue','remoteDesktopToken','refreshToken','Unknown')}
        OutcomeCounts {@('Succeeded','Failed','Unknown')}
        default {@()}
    }
}

function ConvertTo-TokenForgeSignInGuid {
    param($Value)
    $parsed=[guid]::Empty
    if($Value -is [string] -and [guid]::TryParse($Value,[ref]$parsed) -and $parsed -ne [guid]::Empty){return $parsed.ToString()}
    return $null
}

function Get-TokenForgeSignInField {
    param($Object,[string]$Name)
    if($null -eq $Object){return $null}
    if($Object -is [Collections.IDictionary]){if($Object.Contains($Name)){return $Object[$Name]};return $null}
    $property=$Object.PSObject.Properties[$Name]
    if($property){return $property.Value}
    return $null
}

function Resolve-TokenForgeSignInResource {
    param($Inventory,[string]$ResourceId,[string]$ResourceServicePrincipalId)
    $matches=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $evidence=[Collections.Generic.List[string]]::new()
    # A raw sign-in field is never assumed to be an app ID solely because it parses.
    $directoryEntries=@(Get-TokenForgeSignInField $Inventory DirectoryObjects)
    $directoryEntries+=@(Get-TokenForgeSignInField $Inventory Applications|Where-Object {(Get-TokenForgeSignInField $_ Registration) -ceq 'Present'})
    foreach($entry in $directoryEntries){
        if(-not $entry){continue}
        $app=ConvertTo-TokenForgeSignInGuid ([string](Get-TokenForgeSignInField $entry AppId))
        if(-not $app){continue}
        $object=ConvertTo-TokenForgeSignInGuid ([string](Get-TokenForgeSignInField $entry ServicePrincipalObjectId))
        if(-not $object){$object=ConvertTo-TokenForgeSignInGuid ([string](Get-TokenForgeSignInField $entry Id))}
        if($ResourceId -and $app -ceq $ResourceId){$null=$matches.Add($app);$evidence.Add('ResourceIdMatchesDirectoryAppId')}
        if($ResourceId -and $object -and $object -ceq $ResourceId){$null=$matches.Add($app);$evidence.Add('ResourceIdMatchesDirectoryObject')}
        if($ResourceId -and $ResourceId -cin @(Get-TokenForgeSignInField $entry IdentifierUris)){$null=$matches.Add($app);$evidence.Add('ResourceIdMatchesDirectoryIdentifierUri')}
        if($ResourceServicePrincipalId -and $object -and $object -ceq $ResourceServicePrincipalId){$null=$matches.Add($app);$evidence.Add('ResourceServicePrincipalIdMatchesDirectoryObject')}
    }
    $ids=@($matches|Sort-Object)
    [ordered]@{Resolution=if($ids.Count -eq 1){'DirectoryMatched'}elseif($ids.Count -gt 1){'Ambiguous'}else{'Unresolved'};ResolvedAppId=if($ids.Count -eq 1){$ids[0]}else{$null};CandidateAppIds=$ids;MappingEvidence=@($evidence|Sort-Object -Unique)}
}

function Save-TokenForgeSignInCheckpoint {
    param([string]$Path,$Payload)
    if(-not $Path){return}
    $json=ConvertTo-Json -InputObject $Payload -Depth 100 -Compress
    Save-TokenForgeDocument -Document ([ordered]@{Format='TokenForgePrivateSignInCheckpoint';SchemaVersion=2;Payload=$Payload;ContentSha256=(Get-TokenForgeFingerprint $json)}) -Path $Path
}

function Read-TokenForgeSignInCheckpoint {
    param([string]$Path,[string]$Binding)
    $stream=[IO.File]::OpenRead($Path)
    try {
        $length=$stream.Length
        if($length -gt 67108864){throw 'Sign-in checkpoint exceeds the supported size.'}
        $bytes=[byte[]]::new([int]$length)
        $stream.ReadExactly($bytes)
        if($stream.ReadByte() -ne -1){throw 'Sign-in checkpoint grew during reading.'}
    } finally {$stream.Dispose()}
    $value=[TokenForge.Core.DiscoverySourceClaims]::ReadMetadataJson([Text.UTF8Encoding]::new($false,$true).GetString($bytes))
    # Earlier checkpoints can contain raw resource paths and unvalidated page aggregates.
    if($value.Format -cne 'TokenForgePrivateSignInCheckpoint' -or $value.SchemaVersion -ne 2){
        throw 'Unsupported sign-in checkpoint. Start a fresh scan with a new checkpoint path.'
    }
    if($value.Payload.Binding -cne $Binding -or $value.ContentSha256 -cne (Get-TokenForgeFingerprint (ConvertTo-Json -InputObject $value.Payload -Depth 100 -Compress))){throw 'Sign-in checkpoint binding or integrity mismatch.'}
    return $value.Payload
}

function ConvertTo-TokenForgeSignInResourceIdentifier {
    param($Value)
    if($Value -isnot [string]){return $null}
    # Match the literal input. URI normalization could hide user-specific path segments.
    if($Value -cmatch '\Ahttps://(?:graph\.microsoft\.com|management\.azure\.com)/?\z'){return $Value}
    if($Value -cmatch '\A(?<prefix>api://)?(?<id>[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12})\z'){
        $guid=ConvertTo-TokenForgeSignInGuid $Matches.id
        if($guid){return $Matches['prefix']+$guid}
    }
    return $null
}

function ConvertTo-TokenForgeSignInPageUri {
    param($Link)
    $uri=$null
    if($Link -isnot [string] -or $Link.Length -gt 16384 -or
       $Link -notmatch '\Ahttps://graph\.microsoft\.com(?::443)?/' -or
       -not [uri]::TryCreate($Link,[UriKind]::Absolute,[ref]$uri) -or -not $uri.IsWellFormedOriginalString() -or
       $uri.UserInfo -or $uri.Fragment -or $uri.AbsolutePath -cne '/beta/auditLogs/signIns'){
        throw 'Invalid sign-in pagination link or endpoint boundary.'
    }
    return $uri
}
