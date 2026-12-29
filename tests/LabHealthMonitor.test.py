"""Run the cron entry point with synthetic worker data and local-only Git."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
MONITOR = 'Invoke-TokenForgeLabHealthMonitor.py'
PUBLISHER = 'Invoke-TokenForgeLabCatalogPublication.py'
REPORTER = 'Get-TokenForgeLabWorkerHealth.py'
PRIVATE = 'PRIVATE-NEVER-PRINT'
PIN = 'a' * 40


class MonitorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix=PRIVATE)
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / 'worker'
        self.output = self.base / 'monitor/status.json'
        self.repo = self.base / 'repo'
        self.config = self.root / 'config.json'
        self.last = self.root / 'logs/last-status.json'
        self.state = self.root / 'state'
        for directory in (self.root, self.last.parent, self.state, self.root / 'publication',
                          self.output.parent, self.repo):
            directory.mkdir(mode=0o700)
        self.config.touch(mode=0o600)
        self.config.write_text(json.dumps({
            'tenantId': 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'principalName': 'test@example.test',
            'clientId': 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'modulePath': '/unused',
            'portalModulePath': '/unused', 'dependencyLockPath': '/unused', 'passkeyPath': '/unused',
            'issuer': PRIVATE, 'issueNodeId': 'fixture',
            'redirectUri': 'https://login.microsoftonline.com/common/oauth2/nativeclient'}))
        self.job = {'status': 'NoWork', 'exitCode': 0, 'lookedUp': 0, 'message': PRIVATE,
                    'finishedAt': datetime.now(timezone.utc).isoformat(),
                    'catalogPublication': {'status': 'NoWork', 'blocked': 0, 'contradicted': 0,
                                           'catalogCommit': PIN}}
        self.last.write_text(json.dumps(self.job))
        self.scripts = SCRIPTS
        self.git = shutil.which('git')
        self.env = {'PATH': str(self.base), 'GIT_DIR': PRIVATE, 'GIT_CONFIG_COUNT': '17',
                    'GIT_TRACE': str(self.root / 'trace'), 'PYTHONPATH': PRIVATE}
        self.clear = {'status': 'Clear', 'catalogCommit': PIN, 'runs': [], 'partialRuns': [], 'transactions': []}

    def local_git(self):
        for args in (['init', '-q', '--initial-branch=discovery-data'],
                     ['-c', 'user.name=Fixture', '-c', 'user.email=test@example.test',
                      'commit', '-q', '--allow-empty', '-m', 'fixture']):
            subprocess.run([self.git, *args], cwd=self.repo, env={'HOME': str(self.base)}, check=True)
        # Only the real, read-only ref query is redirected to the fixture. No other
        # commands can reach a transport, even if the publisher's command changes.
        shim = self.base / 'git'
        shim.write_text(f"""#!{sys.executable}
import os, sys
assert not any(k in os.environ for k in ('GIT_DIR', 'GIT_CONFIG_COUNT', 'GIT_TRACE'))
args = sys.argv[1:]
assert args[:3] == ['--no-replace-objects', '-C', {str(self.repo)!r}]
if args[5:7] == ['ls-remote', '--exit-code']:
    assert args[7] == '--refs' and args[9:] == ['refs/heads/discovery-data']
    args[8] = {str(self.repo)!r}
elif args[5] != 'config' and args[5:7] != ['ls-remote', '--get-url']:
    sys.exit(1)
os.execv({self.git!r}, [{self.git!r}, *args])
""")
        shim.chmod(0o700)

    def fixture(self, body, reporter=None):
        self.scripts = self.base / 'scripts'
        self.scripts.mkdir(exist_ok=True)
        shutil.copyfile(SCRIPTS / MONITOR, self.scripts / MONITOR)
        shutil.copytree(SCRIPTS / 'tokenforge_lib', self.scripts / 'tokenforge_lib', dirs_exist_ok=True)
        source = (SCRIPTS / REPORTER).read_text()
        if reporter:
            source = source.split("if __name__ == '__main__':")[0] + "if __name__ == '__main__':\n    " + reporter
        (self.scripts / REPORTER).write_text(source)
        (self.scripts / PUBLISHER).write_text(
            f'import sys, time\nassert sys.argv[1] == "--preflight"\nprint("{PRIVATE}", file=sys.stderr)\n' + body)

    def invoke(self, *options, code=0):
        def snapshot():
            return {p: (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
                    for p in self.root.rglob('*')}

        before = snapshot()
        result = subprocess.run([sys.executable, '-I', '-B', '-S', self.scripts / MONITOR,
                                 '--root', self.root, '--config', self.config, '--repo', self.repo,
                                 '--output', self.output, *options], env=self.env, capture_output=True, timeout=6)
        self.assertEqual(snapshot(), before)
        self.assertEqual(result.stderr, b'')
        for token in (PRIVATE, PIN, 'Traceback', 'example.test'):
            self.assertNotIn(token.encode(), result.stdout)
        self.assertEqual(result.returncode, code, result)
        status = json.loads(result.stdout)
        self.assertEqual(status['status'], 'Attention' if code else 'Healthy')
        if code != 1:
            self.assertEqual(result.stdout, self.output.read_bytes())
            self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
            self.assertEqual(list(self.output.parent.iterdir()), [self.output])
        return status

    def test_real_publisher_and_reporter_offline(self):
        self.local_git()
        report = self.invoke()
        self.assertEqual(report['preflight']['status'], 'Clear')
        self.assertEqual(report['lastJob']['status'], 'NoWork')
        (self.state / 'registration-pending.json').write_text(PRIVATE)
        (self.state / ('.legacy-empty-review-' + PRIVATE)).touch()
        blocked = self.invoke(code=2)
        self.assertTrue(blocked['preflight']['registrationPending'])
        self.assertEqual(blocked['preflight']['runReasons'], {'InvalidLegacyEmptyReview': 1})
        self.assertCountEqual(blocked['issues'], ['PreflightBlocked', 'RegistrationPending'])
        (self.base / 'git').unlink()
        self.assertTrue(self.invoke(code=2)['preflight']['remoteTipUnavailable'])

    def test_system_space_is_independent_of_worker_space(self):
        self.local_git()
        self.assertNotIn('systemAvailableBytes', self.invoke())
        report = self.invoke('--min-system-free-bytes', str(2**63), '--min-free-bytes', '0', code=2)
        self.assertEqual(report['issues'], ['LowSystemFreeSpace'])
        self.assertGreaterEqual(report['systemAvailableBytes'], 0)
        self.assertIn('availableBytes', report['disk'])
        self.invoke('--min-system-free-bytes', '0')
        self.invoke('--min-system-free-bytes', '-1', code=1)

    def test_job_failure_and_thresholds_survive_publisher_failure(self):
        self.local_git()
        self.invoke()
        self.last.write_text(json.dumps(dict(self.job, status='Failed', exitCode=9,
                                             finishedAt='2020-01-01T00:00:00Z')))
        self.config.unlink()
        report = self.invoke('--max-age-seconds', '1', '--max-bytes', '0', '--min-free-bytes', str(2**63), code=2)
        self.assertEqual(report['lastJob']['exitCode'], 9)
        self.assertIsNone(report['preflight'])
        self.assertCountEqual(report['issues'], ['PreflightFailed', 'StaleRun', 'JobFailed',
                                                'DiskLimitExceeded', 'LowFreeSpace'])

    def test_bad_preflight_never_reuses_success(self):
        self.fixture(f'print({json.dumps(self.clear)!r})')
        self.invoke()
        for raw, code, issue in [(json.dumps(self.clear), 2, 'PreflightExitMismatch'),
                                 (json.dumps(dict(self.clear, status='Blocked')), 0, 'PreflightExitMismatch'),
                                 (json.dumps(dict(self.clear, registrationPending=True)), 0, 'InvalidPreflight'),
                                 ('{"status":"Blocked",' + json.dumps(self.clear)[1:], 2, 'InvalidPreflight'),
                                 (PRIVATE, 0, 'InvalidPreflight')]:
            with self.subTest(issue=issue):
                self.fixture(f'print({raw!r}); sys.exit({code})')
                report = self.invoke(code=2)
                self.assertEqual(report['issues'], [issue])
                self.assertIsNone(report['preflight'])

    def test_report_failure_and_timeouts(self):
        good = f'print({json.dumps(self.clear)!r})'
        self.fixture(good)
        self.invoke()
        for body, reporter, issue in [('time.sleep(20)', None, 'PreflightTimeout'),
                                      (good, 'import time; time.sleep(20)', 'ReportTimeout'),
                                      (good, f'print("{PRIVATE}"); sys.exit(1)', 'ReportFailed'),
                                      (good, 'main(); sys.exit(2)', 'ReportFailed')]:
            self.fixture(body, reporter)
            self.assertEqual(self.invoke('--timeout-seconds', '1', code=2)['issues'], [issue])

    def test_missing_reporter_replaces_success(self):
        self.fixture(f'print({json.dumps(self.clear)!r})')
        self.invoke()
        (self.scripts / REPORTER).unlink()
        self.assertEqual(self.invoke(code=2)['issues'], ['ReportFailed'])

    def test_invalid_reporter_stops_before_preflight(self):
        marker = self.base / 'preflight-started'
        self.fixture(f"open({str(marker)!r}, 'w').close()")
        (self.scripts / REPORTER).write_text('def malformed(')
        self.assertEqual(self.invoke(code=2)['issues'], ['ReportFailed'])
        self.assertFalse(marker.exists())

    def test_old_success_replaced_before_child_runs(self):
        good = f'print({json.dumps(self.clear)!r})'
        self.fixture(good)
        self.invoke()
        with self.output.open() as previous:
            self.fixture(f"import json\nwith open({str(self.output)!r}) as stream:\n"
                         "    assert json.load(stream)['issues'] == ['MonitorIncomplete']\n" + good)
            self.invoke()
            self.assertNotEqual(os.fstat(previous.fileno()).st_ino, self.output.stat().st_ino)
            self.assertEqual(json.load(previous)['status'], 'Healthy')

    def test_output_is_independent_and_link_free(self):
        self.assertEqual(self.invoke('--timeout-seconds', PRIVATE, code=1)['issues'], ['InvalidArguments'])
        self.invoke('--output', self.state / 'status.json', code=1)
        alias = self.base / 'alias'
        alias.symlink_to(self.output.parent)
        self.invoke('--output', alias / self.output.name, code=1)
        self.output.symlink_to(self.last)
        self.invoke(code=1)
        self.assertTrue(self.output.is_symlink())
        self.output.unlink()
        os.link(self.last, self.output)
        self.invoke(code=1)
        self.assertTrue(self.output.samefile(self.last))


if __name__ == '__main__':
    unittest.main()
