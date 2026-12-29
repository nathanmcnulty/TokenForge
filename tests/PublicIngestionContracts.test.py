"""Offline policy ingestion through the real catalog, delta and review entry points."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
from tokenforge_lib.catalog_quality import SOURCES

from tokenforge_lib import catalog_ingestion as ingest
NATIVE = os.getenv('TOKENFORGE_TEST_NATIVE')
requires_projector = unittest.skipUnless(NATIVE and shutil.which('pwsh'), 'Requires reviewed Linux package and pwsh')
APP = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
OTHER = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
TIME = '2026-12-01T00:00:00Z'
ROW = {'AppId': APP, 'AppDisplayName': '公開アプリ', 'Source': 'EntraDocs', 'AppOwnerOrganizationId': None}


def save(path, value):
    raw = json.dumps(value).encode()
    path.write_bytes(raw)
    return {'file': path.name, 'sha256': hashlib.sha256(raw).hexdigest()}


class PublicIngestion(unittest.TestCase):
    def setUp(self):
        clean_env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        self.enterContext(patch.dict(os.environ, clean_env, clear=True))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / 'catalog'
        self.base = self.root / 'base'
        self.base.mkdir()
        self.inputs = self.root / 'inputs'
        self.inputs.mkdir()
        self.obs = self.root / 'observations.json'
        self.output = self.root / 'output'
        self.git = ['git', '-C', self.repo, '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                    '-c', 'commit.gpgsign=false']
        self.repo.mkdir()
        subprocess.check_call([*self.git, 'init', '-q'])
        stamps = []
        for name, url in SOURCES.items():
            value = {'apps': {}, 'resourceidentifiers': {}} if name == 'roadtools' else []
            pin = save(self.base / (name + '.json'), value)
            stamps.append(dict(source=name, revision='1'*40, sha256=pin['sha256'], currentIdCount=0,
                               url=url))
        for filename, kind, version in [('applications', 'ApplicationMetadata', 2),
                                        ('applications.non-verified', 'NonVerifiedApplications', 1),
                                        ('applications.verified-evidence', 'VerifiedApplicationEvidence', 1)]:
            doc = dict(Format='TokenForge' + kind, SchemaVersion=version, Applications={})
            if kind == 'NonVerifiedApplications':
                doc['Upstream'] = stamps
                # A real split baseline must have a nonempty claim ledger.
                seed = 'cccccccc-cccc-cccc-cccc-cccccccccccc'
                doc['Applications'][seed] = {'Disposition': 'Pending', 'CatalogRecord': {
                    'AppId': seed, 'Records': {'Discovery///': {'Kind': 'Discovery', 'Attributes': {}}}}}
            save(self.repo / (filename + '.json'), doc)
        subprocess.check_call([*self.git, 'add', '.'])
        subprocess.check_call([*self.git, 'commit', '-qm', 'Synthetic baseline'])
        self.parent = subprocess.check_output([*self.git, 'rev-parse', 'HEAD'], text=True).strip()
        self.pin = self.observe([ROW], '2')
        self.args = ['--repo', self.repo, '--baseline-commit', self.parent, '--output', self.output,
                     '--native', NATIVE or 'unused', '--observations', self.obs, '--captures', self.inputs]

    def observe(self, rows, revision):
        pin = save(self.inputs / 'microsoftApps.json', rows)['sha256']
        observations = {name: dict(checkedAt=TIME, revision='1'*40) for name in SOURCES}
        observations['microsoftApps'].update(revision=revision*40, sha256=pin)
        save(self.obs, observations)
        return pin

    def cli(self, tool, *args, expected=0):
        result = subprocess.run([sys.executable, '-B', SCRIPTS / (tool + '.py'), *args],
                                text=True, capture_output=True, timeout=45)
        self.assertEqual(result.returncode, expected, result.stderr)
        return json.loads(result.stdout)

    def ingest(self, expected=0):
        return self.cli('Invoke-TokenForgePublicCatalogIngestion', *self.args, expected=expected)

    def review(self, commit, handoff=None):
        job = dict(format='TokenForgeAppIdReviewJob', catalogCommit=commit, captures='base', issue=151,
                   snapshot=save(self.root / 'issue.json', {'issue': {
                       'number': 151, 'html_url': 'https://github.com/nathanmcnulty/TokenForge/issues/151',
                       'updated_at': TIME, 'body': '<!-- tokenforge-signin-review:v3 -->\n'
                       f'- `{OTHER}` | sign-in | audience unknown | publisher unknown'}}))
        if handoff:
            job['publicHandoff'] = save(self.root / 'handoff.json', handoff)
        path = self.root / 'job.json'
        save(path, job)
        return self.cli('Review-TokenForgeAppIdBatch', '--state', self.root / 'state.sqlite',
                        '--repo', self.repo, '--job', path)

    @requires_projector
    def test_additive_candidate_replays_and_reviews(self):
        commit = self.ingest()['candidate']
        with self.subTest('unrelated review'):
            self.assertEqual(self.review(commit)['counts'], {'Unresolved': 1})
        for revision, rows in [('1', []), ('3', []), ('4', [dict(ROW, AppDisplayName='Changed')])]:
            with self.subTest(revision=revision):
                self.observe(rows, revision)
                delta = self.cli('Diff-TokenForgePublicCatalog', '--baseline-repo', self.repo,
                                 '--baseline-commit', commit, '--observations', self.obs,
                                 '--captures', self.inputs, '--native', NATIVE, '--review', '--backlog-evidence')
                self.assertEqual(delta['review']['reviewItemCount'], 1)
                evidence, = delta['review']['reviewItems'][0]['evidence']
                self.assertEqual(evidence['reason'], 'SourceClaimChanged' if rows else 'SourceClaimRemoved')
                for row in [evidence, *delta['fieldChanges']]:
                    self.assertEqual((row['previousRevision'], row['previousCaptureSha256']), ('2'*40, self.pin))
                review = self.review(commit, delta)
                self.assertEqual(review['status'], 'unchanged' if revision == '3' else 'reviewed')
                report = self.cli('Review-TokenForgeAppIdBatch', '--state', self.root / 'state.sqlite',
                                  '--report', str(review['run']))
                self.assertEqual(report['counts'], {'Unresolved': 2})
                self.assertEqual(report['cases'][APP]['publicMatches'], [])
                receipt = self.root / 'delta.json'
                save(receipt, delta)
                backlog = self.cli('Import-TokenForgeSignInGapReports', '--catalog-repo', self.repo,
                                   '--catalog-commit', commit, '--public-delta', receipt,
                                   '--since', '2026-11-30T00:00:00Z', '--until', TIME)
                case, = backlog['Cases']
                transition, = case['PublicClaimChanges']
                self.assertEqual((case['AppId'], transition['reason']), (APP, evidence['reason']))
                self.assertEqual((transition['previousRevision'], transition['previousCaptureSha256']),
                                 ('2'*40, self.pin))

    @requires_projector
    def test_generated_catalog_passes_discovery_reader(self):
        commit = self.ingest()['candidate']
        doc = json.loads(subprocess.check_output([*self.git, 'show', commit + ':applications.non-verified.json']))
        record = doc['Applications'][APP]['CatalogRecord']
        discovery = record['Records']['Discovery///']
        claim, = discovery['Attributes']['SourceClaims']
        with self.subTest('PowerShell sources'):
            self.assertEqual(discovery['Sources'], [dict(Name=claim['SourceName'], Location=claim['Location'],
                                                         Evidence=claim['Evidence'])])
        catalog = dict(Format='TokenForgeApplicationMetadata', SchemaVersion=2, Applications={APP: record})
        subprocess.run(['pwsh', '-NoProfile', '-Command',
                        "$ErrorActionPreference='Stop'; . ./scripts/TokenForgePublicHealth.ps1; "
                        "Initialize-TokenForgeHealthRuntime $env:TOKENFORGE_TEST_NATIVE; "
                        "$null=[TokenForge.Core.DiscoverySourceClaims]::ReadCatalog([Console]::In.ReadToEnd())"],
                       input=json.dumps(catalog), text=True, cwd=SCRIPTS.parent, check=True, timeout=30)

    @requires_projector
    def test_limit_is_actionable(self):
        self.observe([dict(ROW, AppId=f'aaaaaaaa-aaaa-aaaa-aaaa-{i:012x}') for i in range(26)], '2')
        result = self.ingest()
        self.assertEqual(result['status'], 'BatchLimitExceeded')
        self.assertEqual((result['deferredCount'], result['stagedAppIds']), (26, []))
        self.assertEqual(result, json.loads((self.output / 'result.json').read_bytes()))

    def test_matching_stamps_do_not_require_verified_blob(self):
        self.observe([], '1')
        subprocess.check_call([*self.git, 'rm', '-q', 'applications.json'])
        subprocess.check_call([*self.git, 'commit', '-qm', 'Stamp-only fixture'])
        commit = subprocess.check_output([*self.git, 'rev-parse', 'HEAD'], text=True).strip()
        result = self.cli('Diff-TokenForgePublicCatalog', '--baseline-repo', self.repo,
                          '--baseline-commit', commit, '--observations', self.obs)
        self.assertTrue(result['complete'])

    def test_invocation_error_is_distinct_from_coverage_gap(self):
        result = subprocess.run([sys.executable, '-B', SCRIPTS / 'Invoke-TokenForgePublicCatalogIngestion.py',
                                 *self.args[:-2]], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.output.exists())

    def test_invalid_capture_has_terminal_receipt(self):
        (self.inputs / 'microsoftApps.json').write_bytes(b'[]')
        result = self.ingest(expected=2)
        self.assertEqual(result['coverageGaps'], {'microsoftApps': 'InvalidCapture'})
        self.assertEqual(result, json.loads((self.output / 'result.json').read_bytes()))
        self.assertFalse((self.output / 'candidate.json').exists())

    @requires_projector
    def test_projector_failure_is_incomplete(self):
        self.observe([{'bad': 'shape'}], '2')
        result = self.ingest(expected=2)
        self.assertEqual(result['status'], 'Incomplete')
        comparison = json.loads((self.output / 'comparison.json').read_bytes())
        self.assertEqual(result['coverageGaps'], comparison['coverageGaps'])
        self.assertEqual(result['coverageGaps'], {'microsoftApps': 'InvalidCapture'})

    def test_download_failure_preserves_progress(self):
        args = ['ingest', *map(str, self.args[:8])]

        def download(url, limit):
            if 'roadtools' in url.lower():
                return json.dumps([{'sha': '1'*40}]).encode()
            if 'microsoft-info' in url:
                self.assertIn('roadtools', json.loads((self.output / 'observations.json').read_bytes()))
                raise OSError('private error')
            return json.dumps([{'sha': '1'*40}]).encode()

        with patch.object(sys, 'argv', args), patch.object(ingest, 'download', download), \
                patch.object(os, 'umask'), self.assertRaises(SystemExit) as stopped:
            with patch('builtins.print'):
                runpy.run_path(str(SCRIPTS / 'Invoke-TokenForgePublicCatalogIngestion.py'), run_name='__main__')
        self.assertEqual(stopped.exception.code, 2)
        receipt = json.loads((self.output / 'result.json').read_bytes())
        self.assertEqual(receipt['coverageGaps'], {'microsoftApps': 'Unavailable'})
        self.assertNotIn('private error', str(receipt))


if __name__ == '__main__':
    unittest.main()
