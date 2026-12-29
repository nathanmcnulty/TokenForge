import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
from tokenforge_lib import appid_review_inputs, lab_appid_readback as readback_tool, lab_appid_review as lab, lab_files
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
                       'dependencyLockPath': str(self.state / 'dependencies.json'),
                       'passkeyPath': '/unused/passkey.json', 'issueNodeId': 'fixture',
                       'issuer': 'fixture', 'redirectUri': 'https://login.microsoftonline.com/common/oauth2/nativeclient'}

    def batch(self, registration=1):
        config = self.state / 'config.json'
        config.touch(mode=0o600)
        config.write_text(json.dumps(self.config | {'registrationLimit': registration,
                                                    'registrationClientId': MICROSOFT}))
        snapshot = {'issue': {'number': 151, 'html_url': 'https://github.com/nathanmcnulty/TokenForge/issues/151',
                              'updated_at': '2026-07-01T12:00:00Z', 'body': '<!-- tokenforge-signin-review:v3 -->\n' +
                              '\n'.join(f'- `{app}` | sign-in | audience unknown | publisher unknown'
                                        for app in (APP, SECOND))}}
        self.enterContext(patch.object(readback_tool, 'read_queue', return_value=snapshot))
        self.enterContext(patch.object(lab, 'current_catalog', return_value=('1' * 40, set())))
        self.clock = self.enterContext(patch.object(lab, 'datetime'))
        self.clock.now.return_value = datetime(2026, 7, 1, 12, tzinfo=timezone.utc)
        return SimpleNamespace(config=config, state_dir=self.state, repo='unused', limit=2)

    def test_auth_cleanup_only_removes_stale_private_directories_under_lock(self):
        args = self.batch()
        now = self.clock.now.return_value.timestamp()
        stale = self.state / '.auth-orphan'
        recent = self.state / '.auth-recent'
        other = self.state / '20260101T000000Z-run'
        public = self.state / '.auth-public'
        for path in (stale, recent, other, public):
            path.mkdir(mode=0o700)
            (path / 'request.json').touch()
            os.utime(path, (now, now - 86401))
        public.chmod(0o755)
        os.utime(recent, (now, now - 86400))
        link = self.state / '.auth-link'
        link.symlink_to(other)
        file = self.state / '.auth-file'
        file.touch(mode=0o600)
        os.utime(file, (now, now - 86401))

        with lab_files.worker_lock(self.state), self.assertRaises(BlockingIOError):
            lab.run(args)
        self.assertTrue(stale.exists())
        with patch.object(readback_tool, 'read_queue', side_effect=OSError), self.assertRaises(OSError):
            lab.run(args)
        self.assertFalse(stale.exists())
        for path in (recent, other, public, link):
            self.assertTrue((path / 'request.json').is_file())
        self.assertTrue(file.is_file())

    def test_interrupted_receipt_is_never_visible(self):
        path = self.state / 'readback.json'

        def interrupt(temp, target):
            self.assertEqual(Path(temp).parent, self.state)
            self.assertEqual(Path(temp).stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(Path(temp).read_bytes()), {'rows': []})
            self.assertEqual(target, path)
            self.assertFalse(path.exists())
            raise InterruptedError()

        with patch.object(os, 'replace', side_effect=interrupt), self.assertRaises(InterruptedError):
            lab_files.write_json(path, {'rows': []})
        self.assertEqual(list(self.state.iterdir()), [])
        with patch.object(os, 'fsync', side_effect=OSError()), self.assertRaises(OSError):
            lab_files.write_json(path, {'rows': []})
        self.assertEqual(list(self.state.iterdir()), [])
        digest = lab_files.write_json(path, {'rows': []})
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        with self.assertRaises(FileExistsError):
            lab_files.write_json(path, {})
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)

    def test_registration_rotates_independently_of_lookup_order(self):
        args = self.batch()
        slots = []

        def readback(state, config, selected, registration_ids):
            slots.append(registration_ids)
            self.assertEqual(selected, [APP, SECOND])
            return {'rows': [{'appId': APP, 'outcome': 'OwnerUnavailable', 'audience': None},
                             {'appId': SECOND, 'outcome': 'CreationRefused' if SECOND in registration_ids
                              else 'Missing', 'audience': None}], 'failure': None}

        with patch.object(readback_tool, 'readback', side_effect=readback):
            for day in (1, 8, 15):
                self.clock.now.return_value = self.clock.now.return_value.replace(day=day)
                lab.run(args)
                self.assertEqual(lab.run(args)['status'], 'NoWork')
        self.assertEqual(slots, [[APP], [SECOND], [APP]])

    def test_marker_survives_receipt_failure(self):
        args = self.batch()
        write = lab_files.write_json

        def fail_draft(path, data, **options):
            if path.name == 'reviewed-draft.json':
                raise OSError('disk full')
            return write(path, data, **options)

        with (patch.object(readback_tool, 'readback', return_value={'rows': [], 'failure': 'LookupFailed'}),
              patch.object(lab_files, 'write_json', side_effect=fail_draft), self.assertRaises(OSError)):
            lab.run(args)
        self.assertTrue((self.state / 'registration-pending.json').exists())

    def test_marker_survives_commit_failure(self):
        args = self.batch()
        connect = sqlite3.connect

        def refuse_commit(path):
            connection = connect(path)
            connection.set_authorizer(lambda op, action, *_: sqlite3.SQLITE_DENY
                                      if op == sqlite3.SQLITE_TRANSACTION and action == 'COMMIT'
                                      else sqlite3.SQLITE_OK)
            return connection

        with (patch.object(readback_tool, 'readback', return_value={'rows': [], 'failure': 'LookupFailed'}),
              patch.object(sqlite3, 'connect', side_effect=refuse_commit), self.assertRaises(sqlite3.Error)):
            lab.run(args)
        self.assertTrue((self.state / 'registration-pending.json').exists())

    def test_timeout_keeps_completed_prefix_and_selection(self):
        args = self.batch(registration=0)
        row = {'appId': APP, 'outcome': 'OwnerUnavailable', 'audience': None}

        def interrupt(cmd, **kwargs):
            path = Path(cmd[-1]).with_name('row-0.json')
            lab_files.write_json(path, row)
            raise subprocess.TimeoutExpired(cmd, 540)

        with patch.object(subprocess, 'run', side_effect=interrupt):
            summary = lab.run(args)
            self.assertEqual((summary['status'], summary['lookedUp']), ('Partial', 1))
            run = self.state / summary['run']
            receipt = json.loads((run / 'readback.json').read_bytes())
            self.assertEqual(receipt['rows'], [row])
            self.assertEqual(receipt['selectedAppIds'], [APP, SECOND])
            self.assertEqual(receipt['completedCount'], 1)
            self.assertEqual(receipt['issueSha256'], hashlib.sha256((run / 'issue.json').read_bytes()).hexdigest())
            self.assertEqual(lab.run(args)['status'], 'NoWork')
        self.clock.now.return_value = self.clock.now.return_value.replace(hour=18)
        with patch.object(readback_tool, 'readback', return_value={'rows': [], 'failure': 'LookupFailed'}) as transport:
            lab.run(args)
            self.assertEqual(transport.call_args.args[2], [SECOND])

    def test_timeout_during_registration_keeps_marker_and_rejects_wrong_prefix(self):
        args = self.batch()
        row = {'appId': APP, 'outcome': 'OwnerUnavailable', 'audience': None}

        def interrupt(cmd, **kwargs):
            lab_files.write_json(Path(cmd[-1]).with_name('row-0.json'), row)
            raise subprocess.TimeoutExpired(cmd, 540)

        with (patch.object(readback_tool, 'readback', return_value={'rows': [
                row, {'appId': SECOND, 'outcome': 'Missing', 'audience': None}], 'failure': None})):
            lab.run(args)
        self.clock.now.return_value = self.clock.now.return_value.replace(day=8)
        with patch.object(subprocess, 'run', side_effect=interrupt):
            result = lab.run(args)
            self.assertTrue(result['registrationBlocked'])
            self.assertTrue((self.state / 'registration-pending.json').exists())
            with self.assertRaisesRegex(ValueError, 'Unexpected AppId'):
                readback_tool.readback(self.state, self.config, [SECOND, APP])

    def test_cron_only_prints_allowlisted_phase(self):
        safe = b'Lab AppId verification stopped during IdentityBinding. Details suppressed.\nAADSTS12345\n'
        for stderr, allowed in ((safe, True), (safe + b'private', False),
                                (safe.replace(b'IdentityBinding', b'private'), False)):
            error = subprocess.CalledProcessError(1, [], stderr=stderr)
            with (patch.object(sys, 'argv', ['worker', '--config', '.', '--repo', '.', '--state-dir', '.']),
                  patch.dict(os.environ, {}, clear=True), patch.object(lab, 'run', side_effect=error),
                  patch.object(os, 'umask'), patch('sys.stderr.write') as output, self.assertRaises(SystemExit)):
                runpy.run_path(str(SCRIPTS / 'Invoke-TokenForgeLabAppIdReview.py'), run_name='__main__')
            message = output.call_args.args[0]
            self.assertEqual('IdentityBinding' in message, allowed)
            self.assertNotIn('private', message)
            self.assertNotIn('AADSTS', message)

    def test_partial_read_keeps_findings_and_defers_only_the_failed_id(self):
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
        later = {'appId': THIRD, 'outcome': 'Missing', 'audience': None}
        with (patch.object(readback_tool, 'read_queue', return_value=snapshot),
              patch.object(lab, 'current_catalog', return_value=('1' * 40, set())),
              patch.object(lab, 'datetime') as clock,
              patch.object(readback_tool, 'readback', side_effect=[{'rows': [microsoft], 'failure': 'LookupFailed'},
                                                       {'rows': [later], 'failure': None},
                                                       {'rows': [missing], 'failure': None}]) as transport):
            clock.now.return_value = datetime(2026, 7, 1, 12, tzinfo=timezone.utc)
            first = lab.run(args)
            self.assertEqual((first['status'], first['lookedUp']), ('Partial', 1))
            draft = self.state / first['run'] / 'reviewed-draft.json'
            admitted = appid_review_inputs.read_reviewed(json.loads(draft.read_text()), 151)
            self.assertEqual({row['outcome'] for row in admitted.values()}, {'MicrosoftOwner', 'Audience'})
            self.assertEqual(lab.run(args)['status'], 'Complete')
            self.assertEqual(lab.run(args)['status'], 'NoWork')
            clock.now.return_value = datetime(2026, 7, 1, 18, tzinfo=timezone.utc)
            self.assertEqual(lab.run(args)['status'], 'Complete')
            self.assertEqual([call.args[2] for call in transport.call_args_list],
                             [[APP, SECOND], [THIRD], [SECOND]])

    def test_mismatched_appid_and_inapplicable_audience_are_refused(self):
        with self.assertRaisesRegex(ValueError, 'Unexpected AppId'):
            readback_tool.validate_rows({'rows': [{'appId': SECOND, 'outcome': 'MicrosoftOwner',
                                          'audience': None}], 'failure': None}, [APP])
        with self.assertRaisesRegex(ValueError, 'Unexpected AppId'):
            readback_tool.validate_rows({'rows': [{'appId': APP, 'outcome': 'Missing',
                                          'audience': 'AzureADMyOrg'}], 'failure': None}, [APP])

    def test_uncertain_registration_blocks_writes_after_restart_but_not_reads(self):
        config = self.state / 'config.json'
        config.touch(mode=0o600)
        config.write_text(json.dumps(self.config | {'registrationLimit': 1, 'registrationClientId': MICROSOFT}))
        snapshot = {'issue': {'number': 151, 'html_url': 'https://github.com/nathanmcnulty/TokenForge/issues/151',
                              'updated_at': '2026-07-01T12:00:00Z', 'body': '<!-- tokenforge-signin-review:v3 -->\n'
                              f'- `{APP}` | sign-in | audience unknown | publisher unknown\n'
                              f'- `{SECOND}` | sign-in | audience unknown | publisher unknown'}}
        args = SimpleNamespace(config=config, state_dir=self.state, repo='unused', limit=1)
        pending = self.state / 'registration-pending.json'

        def readback(state, settings, selected, registration_ids=()):
            self.assertTrue(pending.is_file())
            if registration_ids:
                self.assertEqual((selected, registration_ids), ([APP], [APP]))
                return {'rows': [], 'failure': 'RegistrationUncertain'}
            self.assertEqual(selected, [SECOND])
            return {'rows': [{'appId': SECOND, 'outcome': 'Missing', 'audience': None}], 'failure': None}

        with (patch.object(readback_tool, 'read_queue', return_value=snapshot),
              patch.object(lab, 'current_catalog', return_value=('1' * 40, set())),
              patch.object(readback_tool, 'readback', side_effect=readback)):
            self.assertTrue(lab.run(args)['registrationBlocked'])
            self.assertTrue(lab.run(args)['registrationBlocked'])
            self.assertEqual(lab.run(args), {'status': 'NoWork', 'lookedUp': 0, 'registrationBlocked': True})
            self.assertEqual(json.loads(pending.read_text())['appIds'], [APP])

    def test_adding_a_principal_pin_preserves_previous_name_based_cooldowns(self):
        config = self.state / 'config.json'
        config.touch(mode=0o600)
        snapshot = {'issue': {'number': 151, 'html_url': 'https://github.com/nathanmcnulty/TokenForge/issues/151',
                              'updated_at': '2026-07-01T12:00:00Z', 'body': '<!-- tokenforge-signin-review:v3 -->\n'
                              f'- `{APP}` | sign-in | audience unknown | publisher unknown'}}
        args = SimpleNamespace(config=config, state_dir=self.state, repo='unused', limit=1)
        unpinned = {key: value for key, value in self.config.items() if key != 'principalId'}
        config.write_text(json.dumps(unpinned))
        with (patch.object(readback_tool, 'read_queue', return_value=snapshot),
              patch.object(lab, 'current_catalog', return_value=('1' * 40, set())),
              patch.object(readback_tool, 'readback', return_value={'rows': [{'appId': APP, 'outcome': 'Missing',
                                                                  'audience': None}], 'failure': None}) as transport):
            self.assertEqual(lab.run(args)['lookedUp'], 1)
            config.write_text(json.dumps(self.config | {'registrationLimit': 1, 'registrationClientId': MICROSOFT}))
            self.assertEqual(lab.run(args), {'status': 'NoWork', 'lookedUp': 0})
            transport.assert_called_once()

    def test_config_requires_the_dedicated_identity_and_pinned_auth_paths(self):
        config = self.state / 'config.json'
        config.touch(mode=0o600)
        config.write_text(json.dumps(self.config))
        self.assertEqual(lab_files.load_config(config)['clientId'], THIRD)
        for key in ('principalName', 'portalModulePath', 'dependencyLockPath'):
            changed = dict(self.config)
            changed.pop(key)
            config.write_text(json.dumps(changed))
            with self.assertRaisesRegex(ValueError, 'Unexpected configuration fields'):
                lab_files.load_config(config)

    @unittest.skipUnless(shutil.which('pwsh'), 'PowerShell required')
    def test_powershell_binds_identity_before_exact_readback(self):
        portal = self.state / 'Portal'
        portal.mkdir()
        portal_module = portal / 'Portal.psm1'
        portal_module.write_text(r'''
function Invoke-M365PasskeyAuthentication {
    param([Parameter(Mandatory)][string]$KeyFilePath)
    $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $session.UserAgent = 'fixture-agent'
        $cookie = [Net.Cookie]::new('ESTSAUTHPERSISTENT', 'fixture', '/', 'login.microsoftonline.com')
        $cookie.Secure = $true
        $session.Cookies.Add($cookie)
    $session
}
''')
        lock = {'format': 'TokenForgeLabAuthDependencies', 'schemaVersion': 1, 'dependencies': {
            'M365Internals': {'source': 'https://github.com/MSCloudInternals/M365Internals',
                              'commit': 'a' * 40, 'treeSha256': tree_sha256(portal)}}}
        Path(self.config['dependencyLockPath']).write_text(json.dumps(lock))
        module = Path(self.config['modulePath'])
        module.write_text(r'''
Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Security;
namespace TokenForge.Core.V0180 {
    public class OAuthRequest {
        public string ClientId, Tenant, RedirectUri, ResourceId, ResourceUri;
        public string[] Scopes, OAuthScopes;
    }
    public class OAuthHttpResponse { }
    public class Token : IDisposable {
        public SecureString AccessToken = new SecureString();
        public void Dispose() { AccessToken.Dispose(); }
    }
    public static class OAuthTransport {
        public static Token AcquireForAdapter(OAuthRequest plan, string mode, SecureString secret,
            SecureString verifier, string redirect, string cookie,
            Func<HttpClient,Uri,Dictionary<string,string>,string,OAuthHttpResponse> exchange) {
            if (mode != "Cookie" || cookie != "ESTSAUTHPERSISTENT" || secret.Length == 0 || exchange == null ||
                plan.ResourceUri != "https://graph.microsoft.com" || plan.OAuthScopes.Length != 2 ||
                plan.OAuthScopes[0] != "https://graph.microsoft.com/User.Read" ||
                (plan.OAuthScopes[1] != "https://graph.microsoft.com/Application.Read.All" &&
                 plan.OAuthScopes[1] != "https://graph.microsoft.com/Application.ReadWrite.All")) {
                throw new InvalidOperationException("Unexpected authorization request");
            }
            var token = new Token();
            foreach (char value in File.ReadAllText(Environment.GetEnvironmentVariable("TOKENFORGE_LAB_TEST_TOKEN_FILE")))
                token.AccessToken.AppendChar(value);
            return token;
        }
    }
}
"@
$script:MicrosoftOwnerTenants = @('11111111-1111-1111-1111-111111111111')
$script:Registered = $false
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
        if ($payload['missing'] -and -not $script:Registered) { return $null }
        return @{appId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; servicePrincipalType = 'Application'
                 appOwnerOrganizationId = '11111111-1111-1111-1111-111111111111'; signInAudience = 'AzureADMyOrg'}
    }
    if ($AllowNotFound -and $Uri.AbsoluteUri.Contains('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb')) {
        [Environment]::Exit(7)
    }
    throw 'Unexpected lookup URI'
}
function Register-TokenForgeApplication {
    [CmdletBinding(SupportsShouldProcess)]
    param([securestring]$GraphToken, $Application, [switch]$ResolveSignInCandidate)
    $payload = ConvertFrom-TokenForgeJwtPayload $GraphToken
    if (-not $ResolveSignInCandidate -or $Application.AppId -cne 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' -or
        $payload['scp'] -cnotmatch 'Application.ReadWrite.All') { throw 'Unexpected registration' }
    if ($payload['uncertain']) { throw 'Fixture registration response lost' }
    if ($payload['refused']) { throw 'Service principal creation failed (HTTP 400); no consent was granted.' }
    $script:Registered = $true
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
        rows = readback_tool.readback(self.state, self.config, [APP])
        self.assertEqual(readback_tool.validate_rows(rows, [APP]),
                         [{'appId': APP, 'outcome': 'MicrosoftOwner', 'audience': 'AzureADMyOrg'}])

        with self.subTest('abrupt exit after first lookup'):
            self.assertEqual(readback_tool.readback(self.state, self.config, [APP, SECOND]),
                             dict(rows, failure='LookupFailed'))

        self.config.pop('principalId')
        self.assertEqual(readback_tool.readback(self.state, self.config, [APP]), rows)
        self.config['principalName'] = 'other@example.test'
        with self.assertRaises(subprocess.CalledProcessError):
            readback_tool.readback(self.state, self.config, [APP])
        self.config['principalName'] = 'fixture@example.test'
        self.config['principalId'] = SECOND

        for claims in ({'tid': SECOND}, {'appid': APP}, {'aud': 'https://management.azure.com'},
                       {'oid': THIRD}, {'scp': 'User.Read openid profile email'},
                       {'scp': 'User.Read Application.Read.All Mail.Read'}):
            token(**claims)
            with self.assertRaises(subprocess.CalledProcessError) as error:
                readback_tool.readback(self.state, self.config, [APP])
            self.assertIn(b'IdentityBinding', error.exception.stderr)
            self.assertEqual(error.exception.stdout, b'')

        token()
        self.config['tenantId'] = 'dddddddd-dddd-dddd-dddd-dddddddddddd'
        with self.assertRaises(subprocess.CalledProcessError) as error:
            readback_tool.readback(self.state, self.config, [APP])
        self.assertIn(b'IdentityBinding', error.exception.stderr)
        self.assertEqual(error.exception.stdout, b'')

        self.config.update(tenantId=APP, registrationLimit=1, registrationClientId=MICROSOFT)
        token(missing=True)
        self.assertEqual(readback_tool.readback(self.state, self.config, [APP])['rows'][0]['outcome'], 'Missing')
        with self.assertRaises(subprocess.CalledProcessError) as error:
            readback_tool.readback(self.state, self.config, [APP], [APP])
        self.assertIn(b'IdentityBinding', error.exception.stderr)
        token(appid=MICROSOFT, scp='User.Read Application.ReadWrite.All', missing=True)
        self.assertEqual(readback_tool.readback(self.state, self.config, [APP], [APP]), rows)
        token(appid=MICROSOFT, scp='User.Read Application.ReadWrite.All', missing=True, uncertain=True)
        self.assertEqual(readback_tool.readback(self.state, self.config, [APP], [APP]),
                         {'failure': 'RegistrationUncertain', 'rows': []})
        token(appid=MICROSOFT, scp='User.Read Application.ReadWrite.All', missing=True, refused=True)
        refused = readback_tool.readback(self.state, self.config, [APP], [APP])
        refusal_rows = readback_tool.validate_rows(refused, [APP])
        draft = readback_tool.draft_records(refusal_rows, 'a' * 64, '2026-07-01')
        self.assertEqual([(row['outcome'], row['source']) for row in draft],
                         [('Inconclusive', 'CreationRefusal')])

        token()
        lock['dependencies']['M365Internals']['treeSha256'] = '0' * 64
        Path(self.config['dependencyLockPath']).write_text(json.dumps(lock))
        with self.assertRaises(subprocess.CalledProcessError) as error:
            readback_tool.readback(self.state, self.config, [APP])
        self.assertIn(b'Configuration', error.exception.stderr)
        self.assertEqual(error.exception.stdout, b'')


if __name__ == '__main__':
    unittest.main()
