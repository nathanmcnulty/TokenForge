import importlib.util
import json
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


class LabReviewTests(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = {'tenantId': APP, 'principalId': SECOND, 'clientId': THIRD,
                       'modulePath': str(self.state / 'Fixture.psm1'), 'passkeyPath': '/unused/passkey.json',
                       'issueNodeId': 'fixture',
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

    @unittest.skipUnless(shutil.which('pwsh'), 'PowerShell required')
    def test_powershell_binds_identity_before_exact_readback(self):
        module = Path(self.config['modulePath'])
        module.write_text(r'''
$script:MicrosoftOwnerTenants = @('11111111-1111-1111-1111-111111111111')
Add-Type -TypeDefinition @'
namespace TokenForge.Core
{
    public sealed class SoftwarePasskey : System.IDisposable
    {
        public static bool SupportsSharedCounter => true;
        public static SoftwarePasskey Open(string path) => new SoftwarePasskey();
        public Session Authenticate(System.Threading.CancellationToken cancellation) => new Session();
        public void Dispose() {}
    }
    public sealed class Session : System.IDisposable
    {
        public System.Security.SecureString Cookie { get; } = new System.Security.SecureString();
        public string CookieName => "ESTSAUTHPERSISTENT";
        public void Dispose() => Cookie.Dispose();
    }
}
'@
function Get-TokenForgeFingerprint($value) { $value }
function ConvertFrom-TokenForgeJwtPayload($AccessToken) { @{oid = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'} }
function Get-TokenForgeToken($Request, $EstsAuth, $CookieName, $WarningAction) {
    if ($EstsAuth -isnot [securestring] -or $CookieName -cne 'ESTSAUTHPERSISTENT') { throw 'Expected native session' }
    $scopes = @('User.Read', 'Application.Read.All')
    if ($Request.Tenant.StartsWith('d')) { $scopes += 'Application.ReadWrite.All' }
    [pscustomobject]@{AccessToken = (ConvertTo-SecureString 'synthetic-token' -AsPlainText -Force)
        RefreshToken = $null
        TokenClaims = [pscustomobject]@{Readable = $true; HasDelegatedScopeClaim = $true
            ClientId = $Request.ClientId; Audience = $Request.ResourceId
            TenantFingerprint = $Request.Tenant
            PrincipalFingerprint = "$($Request.Tenant)/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
            Scopes = $scopes}}
}
function Invoke-TokenForgeGraph($AccessToken, $Uri, [switch]$AllowNotFound) {
    if ($Uri -ceq 'https://graph.microsoft.com/v1.0/me?$select=id,userPrincipalName') {
        return @{id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'; userPrincipalName = 'fixture@example.test'}
    }
    if (-not $AllowNotFound -or $Uri -cne "https://graph.microsoft.com/v1.0/servicePrincipals(appId='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa')?`$select=appId,servicePrincipalType,appOwnerOrganizationId,signInAudience") {
        throw 'Unexpected lookup URI'
    }
    @{appId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; servicePrincipalType = 'Application'
      appOwnerOrganizationId = '11111111-1111-1111-1111-111111111111'; signInAudience = 'AzureADMyOrg'}
}
Export-ModuleMember -Function Get-TokenForgeToken
''')
        rows = lab.readback(self.state, self.config, [APP])
        self.assertEqual(lab.validate_rows(rows, [APP]),
                         [{'appId': APP, 'outcome': 'MicrosoftOwner', 'audience': 'AzureADMyOrg'}])
        self.config.pop('principalId')
        self.config['principalName'] = 'fixture@example.test'
        self.assertEqual(lab.readback(self.state, self.config, [APP]), rows)
        self.config['principalName'] = 'other@example.test'
        with self.assertRaises(subprocess.CalledProcessError):
            lab.readback(self.state, self.config, [APP])
        self.config['principalName'] = 'fixture@example.test'
        self.config['tenantId'] = 'dddddddd-dddd-dddd-dddd-dddddddddddd'
        with self.assertRaises(subprocess.CalledProcessError) as error:
            lab.readback(self.state, self.config, [APP])
        self.assertIn(b'IdentityBinding', error.exception.stderr)
        self.assertEqual(error.exception.stdout, b'')


if __name__ == '__main__':
    unittest.main()
