import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location('lab', SCRIPTS / 'Invoke-TokenForgeLabAppIdReview.py')
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
APP = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
SECOND = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
THIRD = 'cccccccc-cccc-cccc-cccc-cccccccccccc'
MICROSOFT = '11111111-1111-1111-1111-111111111111'


def tree_sha256(root):
    rows = []
    for path in sorted(Path(root).rglob('*'), key=lambda item: str(item.relative_to(root))):
        if not path.is_file() or '.git' in path.relative_to(root).parts:
            continue
        relative = path.relative_to(root).as_posix()
        rows.append(f'{relative}\0{hashlib.sha256(path.read_bytes()).hexdigest()}\n')
    return hashlib.sha256(''.join(rows).encode()).hexdigest()


def encoded(value):
    return base64.urlsafe_b64encode(json.dumps(value, separators=(',', ':')).encode()).rstrip(b'=').decode()


def jwt(claims):
    return f'{encoded({"alg": "none", "typ": "JWT"})}.{encoded(claims)}.fixture'


class LabReviewTests(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = {'tenantId': APP, 'principalId': SECOND, 'principalName': 'fixture@example.test',
                       'clientId': THIRD, 'modulePath': str(self.state / 'Fixture.psm1'),
                       'portalModulePath': str(self.state / 'Portal' / 'Portal.psm1'),
                       'passkeyModulePath': str(self.state / 'Passkey' / 'Passkey.psm1'),
                       'dependencyLockPath': str(self.state / 'dependencies.json'),
                       'passkeyPath': '/unused/passkey.json', 'issueNodeId': 'fixture',
                       'issuer': 'fixture', 'redirectUri': 'https://login.microsoftonline.com/common/oauth2/nativeclient'}

    def test_partial_read_keeps_completed_findings_and_retries_the_remaining_id(self):
        config = self.state / 'config.json'
        config.touch(mode=0o600)
        config.write_text(json.dumps(self.config))
        snapshot = {'issue': {'number': 151, 'html_url': 'https://github.com/nathanmcnulty/TokenForge/issues/151',
                              'updated_at': '2026-07-01T12:00:00Z', 'body': '<!-- tokenforge-signin-review:v3 -->\n' +
                              '\n'.join(f'- `{app}` | sign-in | audience unknown | publisher unknown'
                                        for app in (APP, SECOND, THIRD))}}
        args = SimpleNamespace(config=config, state_dir=self.state, repo='unused', limit=2)
        microsoft = {'appId': APP, 'outcome': 'MicrosoftOwner', 'audience': 'AzureADMultipleOrgs'}
        missing = {'appId': SECOND, 'outcome': 'Missing', 'audience': None}
        with (patch.object(lab, 'read_queue', return_value=snapshot),
              patch.object(lab, 'current_catalog', return_value=('1' * 40, {THIRD})),
              patch.object(lab, 'readback', side_effect=[{'rows': [microsoft], 'failure': 'LookupFailed'},
                                                       {'rows': [missing], 'failure': None}]) as transport):
            first = lab.run(args)
            self.assertEqual((first['status'], first['lookedUp']), ('Partial', 1))
            draft = self.state / first['run'] / 'reviewed-draft.json'
            admitted = lab.review.read_reviewed(json.loads(draft.read_text()), 151)
            self.assertEqual({row['outcome'] for row in admitted.values()}, {'MicrosoftOwner', 'Audience'})
            self.assertEqual(lab.run(args)['status'], 'Complete')
            self.assertEqual(lab.run(args)['status'], 'NoWork')
            self.assertEqual([call.args[2] for call in transport.call_args_list], [[APP, SECOND], [SECOND]])

    def test_mismatched_appid_and_inapplicable_audience_are_refused(self):
        with self.assertRaisesRegex(ValueError, 'Unexpected AppId'):
            lab.validate_rows({'rows': [{'appId': SECOND, 'outcome': 'MicrosoftOwner',
                                          'audience': None}], 'failure': None}, [APP])
        with self.assertRaisesRegex(ValueError, 'Unexpected AppId'):
            lab.validate_rows({'rows': [{'appId': APP, 'outcome': 'Missing',
                                          'audience': 'AzureADMyOrg'}], 'failure': None}, [APP])

    def test_config_requires_the_dedicated_identity_and_pinned_auth_paths(self):
        config = self.state / 'config.json'
        config.touch(mode=0o600)
        config.write_text(json.dumps(self.config))
        self.assertEqual(lab.load_config(config)['clientId'], THIRD)
        for key in ('principalName', 'portalModulePath', 'passkeyModulePath', 'dependencyLockPath'):
            changed = dict(self.config)
            changed.pop(key)
            config.write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError, 'Unexpected configuration fields'):
                lab.load_config(config)

    @unittest.skipUnless(shutil.which('pwsh'), 'PowerShell required')
    def test_powershell_binds_identity_before_exact_readback(self):
        portal = self.state / 'Portal'
        passkeys = self.state / 'Passkey'
        portal.mkdir()
        passkeys.mkdir()
        portal_module = portal / 'Portal.psm1'
        passkey_module = passkeys / 'Passkey.psm1'
        portal_module.write_text(r'''
function Invoke-M365PasskeyAuthentication {
    param([Parameter(Mandatory)][string]$KeyFilePath)
    $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $session.UserAgent = 'fixture-agent'
    $session
}
''')
        passkey_module.write_text(r'''
function New-EntraPkceChallenge { @{Verifier = 'verifier'; Challenge = 'challenge'; State = 'state'} }
function Get-EntraAuthorizationCodeFromSession { param($WebSession, $Authority, $ClientId, $RedirectUri, $Scopes, $UserPrincipalName, $Pkce, $UserAgent) 'fixture-code' }
function Request-EntraTokenByAuthorizationCode {
    param($Authority, $ClientId, $Code, $RedirectUri, $CodeVerifier, $Scopes, $UserAgent)
    @{access_token = Get-Content -LiteralPath $env:TOKENFORGE_LAB_TEST_TOKEN_FILE -Raw; refresh_token = $null}
}
''')
        lock = {'format': 'TokenForgeLabAuthDependencies', 'schemaVersion': 1, 'dependencies': {
            'M365Internals': {'source': 'https://github.com/MSCloudInternals/M365Internals',
                              'commit': 'a' * 40, 'treeSha256': tree_sha256(portal)},
            'Passkey': {'source': 'https://github.com/nathanmcnulty/research-passkeys',
                        'commit': 'b' * 40, 'treeSha256': tree_sha256(passkeys)}}}
        Path(self.config['dependencyLockPath']).write_text(json.dumps(lock))
        module = Path(self.config['modulePath'])
        module.write_text(r'''
$script:MicrosoftOwnerTenants = @('11111111-1111-1111-1111-111111111111')
function ConvertFrom-TokenForgeJwtPayload {
    param([securestring]$AccessToken)
    $text = [Net.NetworkCredential]::new('', $AccessToken).Password
    $part = $text.Split('.')[1].Replace('-', '+').Replace('_', '/')
    $part += '=' * ((4 - $part.Length % 4) % 4)
    [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($part)) | ConvertFrom-Json -AsHashtable
}
function Invoke-TokenForgeGraph {
    param([securestring]$AccessToken, [uri]$Uri, [switch]$AllowNotFound)
    $payload = ConvertFrom-TokenForgeJwtPayload $AccessToken
    if ($Uri.AbsoluteUri -ceq 'https://graph.microsoft.com/v1.0/me?$select=id,userPrincipalName') {
        return @{id = $payload['oid']; userPrincipalName = $payload['upn']}
    }
    if ($AllowNotFound -and $Uri.AbsoluteUri -ceq "https://graph.microsoft.com/v1.0/servicePrincipals(appId='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa')?`$select=appId,servicePrincipalType,appOwnerOrganizationId,signInAudience") {
        return @{appId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; servicePrincipalType = 'Application'
                 appOwnerOrganizationId = '11111111-1111-1111-1111-111111111111'; signInAudience = 'AzureADMyOrg'}
    }
    throw 'Unexpected lookup URI'
}
Export-ModuleMember -Function Invoke-TokenForgeGraph
''')
        token_file = self.state / 'token.jwt'
        old_token = os.environ.get('TOKENFORGE_LAB_TEST_TOKEN_FILE')
        os.environ['TOKENFORGE_LAB_TEST_TOKEN_FILE'] = str(token_file)
        self.addCleanup(lambda: os.environ.pop('TOKENFORGE_LAB_TEST_TOKEN_FILE', None) if old_token is None
                        else os.environ.__setitem__('TOKENFORGE_LAB_TEST_TOKEN_FILE', old_token))

        def token(**overrides):
            claims = {'tid': APP, 'appid': THIRD, 'aud': 'https://graph.microsoft.com',
                      'oid': SECOND, 'upn': 'fixture@example.test',
                      'scp': 'User.Read Application.Read.All openid profile email'}
            claims.update(overrides)
            token_file.write_text(jwt(claims))

        token()
        rows = lab.readback(self.state, self.config, [APP])
        self.assertEqual(lab.validate_rows(rows, [APP]),
                         [{'appId': APP, 'outcome': 'MicrosoftOwner', 'audience': 'AzureADMyOrg'}])

        self.config.pop('principalId')
        self.assertEqual(lab.readback(self.state, self.config, [APP]), rows)
        self.config['principalName'] = 'other@example.test'
        with self.assertRaises(subprocess.CalledProcessError):
            lab.readback(self.state, self.config, [APP])
        self.config['principalName'] = 'fixture@example.test'
        self.config['principalId'] = SECOND

        for claims in ({'tid': SECOND}, {'appid': APP}, {'aud': 'https://management.azure.com'},
                       {'oid': THIRD}, {'scp': 'User.Read openid profile email'},
                       {'scp': 'User.Read Application.Read.All Mail.Read'}):
            token(**claims)
            with self.assertRaises(subprocess.CalledProcessError) as error:
                lab.readback(self.state, self.config, [APP])
            self.assertIn(b'IdentityBinding', error.exception.stderr)
            self.assertEqual(error.exception.stdout, b'')

        token()
        self.config['tenantId'] = 'dddddddd-dddd-dddd-dddd-dddddddddddd'
        with self.assertRaises(subprocess.CalledProcessError) as error:
            lab.readback(self.state, self.config, [APP])
        self.assertIn(b'IdentityBinding', error.exception.stderr)
        self.assertEqual(error.exception.stdout, b'')

        token()
        lock['dependencies']['Passkey']['treeSha256'] = '0' * 64
        Path(self.config['dependencyLockPath']).write_text(json.dumps(lock))
        with self.assertRaises(subprocess.CalledProcessError) as error:
            lab.readback(self.state, self.config, [APP])
        self.assertIn(b'Configuration', error.exception.stderr)
        self.assertEqual(error.exception.stdout, b'')


if __name__ == '__main__':
    unittest.main()
