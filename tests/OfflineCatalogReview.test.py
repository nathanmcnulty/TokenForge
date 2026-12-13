"""Exercise private catalog review, optionally with installed CLI and bindings.

For binding conformance, run with the installed wheel's isolated Python and
set TOKENFORGE_REVIEW_TEST_BINARY and TOKENFORGE_REVIEW_TEST_MODULE to the
native executable and installed PowerShell module manifest.
"""

import errno
import hashlib
import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import runpy
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch


FILES = Path(__file__).resolve().parents[1]
FIXTURE = runpy.run_path(str(FILES / 'tests/ObservedClientAudit.test.py'))
APP = FIXTURE['CLIENT']
RESOURCE = FIXTURE['RESOURCE']
SCRIPT = FILES / 'scripts/Run-TokenForgeCatalogReview.py'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def reseal_audit(bundle, audit):
    (bundle / 'audit.json').write_text(json.dumps(audit))
    audit_sha = digest(bundle / 'audit.json')
    trusted_path = bundle / 'trusted-v3.json'
    trusted = json.loads(trusted_path.read_bytes())
    trusted['PrivateAuditSha256'] = audit_sha
    trusted_path.write_text(json.dumps(trusted))
    comparison_path = bundle / 'comparison.json'
    comparison = json.loads(comparison_path.read_bytes())
    comparison['current']['auditSha256'] = audit_sha
    comparison_path.write_text(json.dumps(comparison))
    path = bundle / 'BUNDLE.json'
    receipt = json.loads(path.read_bytes())
    for name in ('audit.json', 'trusted-v3.json', 'comparison.json'):
        receipt['files'][name] = digest(bundle / name)
    path.write_text(json.dumps(receipt))
    return digest(path)


class OfflineCatalogReviewTests(unittest.TestCase):
    git = FIXTURE['ObservedClientAuditTests'].git
    write = FIXTURE['ObservedClientAuditTests'].write
    write_evidence = FIXTURE['ObservedClientAuditTests'].write_evidence
    commit = FIXTURE['ObservedClientAuditTests'].commit

    def setUp(self):
        FIXTURE['ObservedClientAuditTests'].setUp(self)
        self.baseline = self.repo / 'seed-audit.json'
        self.baseline.write_bytes(subprocess.check_output([
            sys.executable, '-B', FILES / 'scripts/Measure-TokenForgeObservedClientAudit.py',
            '--catalog-repo', self.repo, '--catalog-commit', self.pin,
        ], timeout=20))

    def run_command(self, *arguments, ok=True, env=None):
        process = subprocess.run([sys.executable, '-B', SCRIPT, *arguments],
                                 cwd=self.repo, env=env, capture_output=True, timeout=25)
        self.assertEqual(process.returncode, 0 if ok else 1, process.stderr.decode())
        if ok:
            return json.loads(process.stdout)
        self.assertEqual(process.stdout, b'')

    def plan(self, *rows, as_of='2026-12-12'):
        inputs = {}
        if rows:
            self.write('capture.json', {'format': 'TokenForgeApprovedConfigurationReadback', 'schemaVersion': 1,
                                        'catalogCommit': self.pin, 'records': rows})
            inputs['approvedConfigurationReadback'] = {'file': 'capture.json',
                                                        'sha256': digest(self.repo / 'capture.json')}
        self.write('plan.json', {'format': 'TokenForgeCatalogReviewPlan', 'schemaVersion': 1, 'catalogCommit': self.pin,
                                 'asOf': as_of, 'staleAfterDays': 365, 'inputs': inputs})
        return self.repo / 'plan.json'

    def prepare(self, name, plan, prior=None, ok=True):
        output = self.repo / name
        if prior:
            path, summary = prior
            baseline = ('--previous', path, '--previous-sha256', summary['bundleSha256'])
        else:
            baseline = ('--baseline', self.baseline, '--baseline-sha256', digest(self.baseline))
        result = self.run_command('prepare', '--catalog-repo', self.repo, '--plan', plan,
                                  '--plan-sha256', digest(plan), '--output', output, *baseline, ok=ok)
        return output, result

    def test_draft_plan_prepares_identically_to_a_manual_plan(self):
        directory = self.repo / 'inputs'
        directory.mkdir()

        def evidence(name, raw):
            path = directory / name
            path.write_bytes(raw)
            return {'file': name, 'sha256': digest(path)}

        table = evidence('microsoft.html', (
            '<table><tr><th>Application ID</th><th>Application name</th></tr>'
            f'<tr><td>{APP}</td><td>Fictional App</td></tr></table>').encode())
        capture = evidence('publication.txt', APP.encode())
        manifest = evidence('reviewed.json', json.dumps({
            'format': 'TokenForgeReviewedConfigurationEvidence', 'schemaVersion': 1,
            'catalogCommit': self.pin,
            'sources': [capture | {'kind': 'publicDocumentation', 'url': 'https://example.invalid/config'}],
            'claims': [{'appId': APP, 'field': 'SignInAudience', 'value': 'AzureADMyOrg',
                        'sourceSha256': capture['sha256'], 'locator': 'fixture'}],
        }).encode())
        readback = evidence('readback.json', json.dumps({
            'format': 'TokenForgeApprovedConfigurationReadback', 'schemaVersion': 1,
            'catalogCommit': self.pin, 'records': [self.readback('2026-12-12', 'AzureADMyOrg')],
        }).encode())
        grants = sorted([evidence(f'grant-{day}.json', json.dumps({
            'Format': 'TokenForgeGrantConsentAuditInput', 'SchemaVersion': 2,
            'Events': [{'Activity': 'Add delegated permission grant', 'ObservedAt': f'2026-12-{day}T03:00:00Z',
                        'Result': 'success', 'ClientAppId': APP, 'ResourceAppId': RESOURCE,
                        'GrantId': 'fixture', 'ScopesBefore': [], 'ScopesAfter': ['Example.Read']}],
        }).encode()) for day in (10, 11)], key=lambda item: item['sha256'])
        base = ['draft-plan', '--catalog-repo', self.repo, '--input-dir', directory,
                '--catalog-commit', self.pin, '--as-of', '2026-12-12', '--stale-after-days', '90']
        flags = []
        for flag, item in (('--microsoft-table', table), ('--reviewed-configuration', manifest),
                           ('--approved-configuration-readback', readback)):
            flags.extend((flag, item['file'], item['sha256']))
        grant_flags = [('--approved-grant-audit', item['file'], item['sha256']) for item in grants]
        before = {path.name: digest(path) for path in directory.iterdir()}
        command = [sys.executable, '-B', SCRIPT, *base, *flags, '--same-tenant', '--include-grant-only-pairs']
        raw = subprocess.check_output([*command, *grant_flags[1], *grant_flags[0]], timeout=25)
        self.assertEqual(raw, subprocess.check_output([*command, *grant_flags[0], *grant_flags[1]], timeout=25))
        manual = {
            'format': 'TokenForgeCatalogReviewPlan', 'schemaVersion': 1, 'catalogCommit': self.pin,
            'asOf': '2026-12-12', 'staleAfterDays': 90, 'includeGrantOnlyPairs': True,
            'inputs': {'microsoftTable': table, 'reviewedConfiguration': manifest,
                       'approvedConfigurationReadback': readback,
                       'approvedGrantAudits': {'sameTenant': True, 'captures': grants}},
        }
        manual_raw = (json.dumps(manual, sort_keys=True, indent=2) + '\n').encode()
        self.assertEqual(json.loads(raw), manual)
        self.assertEqual(raw, manual_raw)
        self.assertEqual({path.name: digest(path) for path in directory.iterdir()}, before)
        draft_path, manual_path = directory / 'draft.json', directory / 'manual.json'
        draft_path.write_bytes(raw)
        manual_path.write_bytes(manual_raw)
        bundle, receipt = self.prepare('draft-round', draft_path)
        _, manual_receipt = self.prepare('manual-round', manual_path)
        self.assertEqual(receipt, manual_receipt)
        self.assertEqual(digest(bundle / 'inputs' / capture['file']), capture['sha256'])

        single = self.run_command(*base, *grant_flags[0])
        self.assertEqual(single['inputs'], {'approvedGrantAudit': grants[0]})
        self.assertNotIn('includeGrantOnlyPairs', single)
        self.run_command(*base, *grant_flags[0], *grant_flags[1], ok=False)
        self.run_command(*base, '--same-tenant', *grant_flags[0], *grant_flags[0], ok=False)
        self.run_command(*base, '--same-tenant', *grant_flags[0], ok=False)

    def test_draft_plan_rejects_invalid_pins_and_arguments_without_stdout(self):
        base = ('draft-plan', '--catalog-commit', self.pin, '--as-of', '2026-12-12')
        empty = self.run_command(*base)
        self.assertEqual(empty['staleAfterDays'], 365)
        self.assertEqual(empty['inputs'], {})
        path = self.repo / 'source.json'
        path.write_bytes(b'fictional')
        pin = digest(path)
        (self.repo / 'alias.json').symlink_to(path)
        os.mkfifo(self.repo / 'fifo.json')
        for filename, checksum in ((path.name, '0' * 64), (path.name, pin.upper()), ('missing.json', pin),
                                   ('../source.json', pin), (str(path), pin), ('alias.json', pin),
                                   ('fifo.json', pin), ('.git', pin)):
            with self.subTest(filename=filename, checksum=checksum):
                self.run_command(*base, '--microsoft-table', filename, checksum, ok=False)
        for source in ({'file': path.name}, {'file': 'alias.json', 'sha256': pin},
                       {'file': 'missing.json', 'sha256': pin}, {'file': '../source.json', 'sha256': pin},
                       {'file': path.name, 'sha256': '0' * 64}):
            with self.subTest(source=source):
                self.write('manifest.json', {'sources': [source]})
                self.run_command(*base, '--reviewed-configuration', 'manifest.json',
                                 digest(self.repo / 'manifest.json'), ok=False)
        for arguments, status in (
                (('--catalog-commit', 'HEAD', '--as-of', '2026-12-12'), 1),
                (('--catalog-commit', '0' * 40, '--as-of', '2026-12-12'), 1),
                (('--catalog-commit', self.pin, '--as-of', '2026-02-30'), 1),
                ((*base[1:], '--stale-after-days', '0'), 1),
                ((*base[1:], '--stale-after-days', '3651'), 1),
                ((*base[1:], '--input-dir', path), 1),
                ((*base[1:], '--approved-configuration-readback', path.name, pin,
                  '--approved-configuration-readback', path.name, pin), 1),
                ((*base[1:], '--approved-grant-audit', path.name), 2),
                (('--catalog-commit', self.pin), 2)):
            with self.subTest(arguments=arguments):
                result = subprocess.run([sys.executable, '-B', SCRIPT, 'draft-plan', *arguments],
                                        cwd=self.repo, capture_output=True, timeout=25)
                self.assertEqual(result.returncode, status, result.stderr.decode())
                self.assertEqual(result.stdout, b'')

    def readback(self, day, audience=None, identifier_uris=None):
        record = {'appId': APP, 'observedOn': day, 'recordKind': 'applicationRegistration'}
        if audience is not None:
            record['signInAudience'] = audience
        if identifier_uris is not None:
            record['identifierUris'] = identifier_uris
        return record

    @staticmethod
    def case(bundle, field):
        cases = json.loads((bundle / 'cases.json').read_bytes())
        return next(row for row in cases if row['field'] == field)

    def decision(self, bundle_sha, case, state='acknowledged'):
        path = self.repo / 'review.json'
        self.write(path.name, {'format': 'TokenForgeCatalogReviewDecisions', 'schemaVersion': 1,
                               'bundleSha256': bundle_sha, 'decidedOn': '2026-12-12', 'decisions': [{
                                   'caseId': case['caseId'], 'evidenceSha256': case['evidenceSha256'],
                                   'state': state, 'reason': 'Preserve both sources while reviewing.'}]})
        return path

    def review(self, source, name, decision, ok=True):
        bundle, receipt = source
        output = self.repo / name
        summary = self.run_command('review', '--bundle', bundle, '--bundle-sha256', receipt['bundleSha256'],
                                   '--decisions', decision, '--decisions-sha256', digest(decision),
                                   '--output', output, ok=ok)
        return output, summary

    def replay_chain_cli(self, *arguments, status=0, error=b'', local_repo=True, env=None,
                         command='replay-chain'):
        source = ('--catalog-repo', self.repo) if local_repo else ()
        process = subprocess.run([sys.executable, '-B', SCRIPT, command, *source, *arguments],
                                 cwd=self.repo, env=env, capture_output=True, timeout=25)
        self.assertEqual(process.returncode, status, process.stderr.decode())
        if status:
            self.assertEqual(process.stdout, b'')
            self.assertIn(error, process.stderr)
        else:
            self.assertEqual(process.stderr, b'')
        return process.stdout

    def write_chain_manifest(self, path, *rounds):
        self.write(path, {'format': 'TokenForgeCatalogReviewChainManifest', 'schemaVersion': 1,
                          'rounds': [{'path': locator, 'sha256': pin} for locator, pin in rounds]})
        return self.repo / path

    def verify_chain_report_cli(self, directory, pin, **kwargs):
        return self.replay_chain_cli('--report-directory', directory, '--manifest-sha256', pin,
                                     command='verify-chain-report', local_repo=False,
                                     env=dict(os.environ, PATH=''), **kwargs)

    def test_report_chain_matches_standalone_and_relocated_pack_bytes(self):
        first = self.prepare('prepared', self.plan(self.readback('2025-12-01', 'AzureADMyOrg'),
                                                  self.readback('2026-12-10', 'AzureADMultipleOrgs')))
        reviewed = self.review(first, 'reviewed', self.decision(
            first[1]['bundleSha256'], self.case(first[0], 'SignInAudience')))
        rounds = [(root, receipt['bundleSha256']) for root, receipt in (first, reviewed)]
        flags = [arg for root, pin in rounds for arg in ('--round', root, pin)]
        selection = ('--metadata-app', APP, '--metadata-field', 'SignInAudience')
        modes = {'replay.json': (), 'case-progress.json': ('--case-progress',),
                 'review-metrics.json': ('--review-metrics',), 'metadata-history.json': selection}
        expected = {name: self.replay_chain_cli(*flags, *mode) for name, mode in modes.items()}
        metrics = json.loads(expected['review-metrics.json'])
        self.assertEqual(metrics['rounds'][1]['reviewerActions'], 1)

        handoff = self.repo / 'handoff'
        archive = self.run_command('export-chain', '--include-catalog', '--output', handoff, *flags)
        locator = ('--chain-manifest', handoff / archive['manifest'],
                   '--chain-manifest-sha256', archive['manifestSha256'])
        pack = ('--catalog-pack', handoff / archive['catalogPack'],
                '--catalog-pack-sha256', archive['catalogPackSha256'])
        output = self.repo / 'reports'
        alternate = self.repo / 'archive-reports'
        summary = self.replay_chain_cli('--output', output, *flags, *selection, command='report-chain')
        scratch = self.repo / 'scratch'
        scratch.mkdir()
        env = dict(os.environ, TMPDIR=str(scratch), PYTHONHASHSEED='37')
        self.assertEqual(summary, self.replay_chain_cli('--output', alternate, *locator, *pack, *selection,
                                                        local_repo=False, env=env, command='report-chain'))
        self.assertEqual(list(scratch.iterdir()), [])
        receipt = json.loads(summary)
        manifest = output / receipt['manifest']
        self.assertEqual(receipt['manifestSha256'], digest(manifest))
        self.assertEqual(manifest.read_bytes(), (alternate / manifest.name).read_bytes())
        self.assertEqual(json.loads(manifest.read_bytes()), {
            'format': 'TokenForgeCatalogReviewChainReportManifest', 'schemaVersion': 1,
            'files': {name: hashlib.sha256(raw).hexdigest() for name, raw in expected.items()},
            'rounds': [{'bundleSha256': pin, 'catalogCommit': self.pin} for _, pin in rounds],
        })
        for directory in (output, alternate):
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            self.assertEqual({p.name for p in directory.iterdir()}, {*expected, manifest.name})
            for path in directory.iterdir():
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                if path.name in expected:
                    self.assertEqual(path.read_bytes(), expected[path.name])

        standard = self.repo / 'standard-reports'
        command = ('--output', standard, *flags)
        self.replay_chain_cli(*command, command='report-chain')
        self.assertEqual({p.name for p in standard.iterdir()},
                         {*expected, manifest.name} - {'metadata-history.json'})
        for name in ('replay.json', 'case-progress.json', 'review-metrics.json'):
            self.assertEqual((standard / name).read_bytes(), expected[name])
        for directory in (alternate, standard):
            relocated = directory.rename(scratch / directory.name)
            pin = digest(relocated / 'manifest.json')
            report_manifest = json.loads((relocated / 'manifest.json').read_bytes())
            self.assertEqual(json.loads(self.verify_chain_report_cli(relocated, pin)), {
                'manifest': 'manifest.json', 'manifestSha256': pin,
                'files': report_manifest['files'], 'roundCount': 2, 'rounds': report_manifest['rounds'],
            })
            self.assertEqual(digest(relocated / 'manifest.json'), pin)
            self.assertEqual({p.name: digest(p) for p in relocated.iterdir() if p.name != 'manifest.json'},
                             report_manifest['files'])
            relocated.rename(directory)
        self.replay_chain_cli(*command, command='report-chain', status=1, error=b'already exists')
        self.assertEqual((standard / 'replay.json').read_bytes(), expected['replay.json'])

        failed = self.repo / 'failed-reports'
        self.replay_chain_cli('--output', failed, *flags[:-1], '0' * 64, *pack,
                              command='report-chain', local_repo=False, env=env, status=1,
                              error=b'Evidence digest does not match')
        self.assertFalse(failed.exists())
        self.assertEqual(list(scratch.iterdir()), [])
        self.assertEqual(list(self.repo.glob('.tokenforge-review-*')), [])
        alias = self.repo / 'source-alias'
        alias.symlink_to(first[0], target_is_directory=True)
        for parent in (first[0], alias):
            self.replay_chain_cli('--output', parent / 'reports', *flags, command='report-chain',
                                  status=1, error=b'inside a source round')
        self.assertEqual(self.replay_chain_cli(*flags), expected['replay.json'])

        with patch.object(sys, 'path', [str(SCRIPT.parent), *sys.path]):
            module = runpy.run_path(str(SCRIPT))
        report = module['report_chain']
        args = SimpleNamespace(output=failed, catalog_repo=self.repo, catalog_pack=None,
                               metadata_app=APP, metadata_field=None)

        def fail_second_write(path, raw):
            if path.name == 'case-progress.json':
                self.assertEqual((path.parent / 'replay.json').read_bytes(), expected['replay.json'])
                raise OSError('injected report write failure')
            module['private_write'](path, raw)

        with patch.dict(report.__globals__, private_write=fail_second_write):
            with self.assertRaisesRegex(OSError, 'injected report write failure'):
                report(args, rounds)
        self.assertFalse(failed.exists())
        self.assertEqual(list(self.repo.glob('.tokenforge-review-*')), [])

        for extra, error in ((('--metadata-field', 'SignInAudience'), b'requires --metadata-app'),
                             (('--metadata-app', 'not-an-app'), b'canonical nonzero AppId'),
                             (('--case-progress',), b'unrecognized arguments'),
                             (('--review-metrics',), b'unrecognized arguments'),
                             (pack, b'not allowed with argument'),
                             (locator, b'not allowed with argument')):
            with self.subTest(extra=extra):
                self.replay_chain_cli('--output', failed, *flags, *extra, command='report-chain',
                                      status=2, error=error)
                self.assertFalse(failed.exists())

    def test_verify_chain_report_rejects_invalid_pins_manifests_and_entries(self):
        first, receipt = self.prepare('prepared', self.plan())
        output = self.repo / 'reports'
        self.replay_chain_cli('--output', output, '--round', first, receipt['bundleSha256'],
                              command='report-chain')
        manifest = output / 'manifest.json'
        raw = manifest.read_bytes()
        pin = digest(manifest)

        def reject(expected_pin=pin, error=b'', directory=output):
            self.verify_chain_report_cli(directory, expected_pin, status=1, error=error)

        reject('0' * 64, b'independent pin')
        reject('invalid', b'exact manifest SHA-256')
        manifest.write_bytes(raw + b'\n')
        reject(error=b'independent pin')
        self.verify_chain_report_cli(output, digest(manifest))
        for malformed in (b'\xff', raw.replace(b'"schemaVersion":1', b'"schemaVersion":1,"schemaVersion":1'),
                          raw.replace(b'"schemaVersion":1', b'"schemaVersion":true'),
                          raw.replace(b'"replay.json"', b'"../replay.json"'),
                          raw.replace(b'"replay.json"', b'"other.json"'),
                          raw.replace(b'"bundleSha256"', b'"wrongKey"'),
                          raw.replace(self.pin.encode(), b'BAD')):
            with self.subTest(malformed=malformed):
                self.assertNotEqual(malformed, raw)
                manifest.write_bytes(malformed)
                reject(digest(manifest))
        # Exercise an actual hole beyond the first allocated extent.
        for path in (manifest, output / 'review-metrics.json'):
            original_bytes = path.read_bytes() if path != manifest else raw
            path.write_bytes(original_bytes)
            with path.open('r+b') as stream:
                stream.truncate(64 * 1024 * 1024)
                try:
                    hole = os.lseek(stream.fileno(), 0, os.SEEK_HOLE)
                except OSError:
                    hole = stream.seek(0, os.SEEK_END)
                info = os.fstat(stream.fileno())
                sparse = hole < info.st_size
            reject(error=b'sparse holes' if sparse else b'independent pin')
            path.write_bytes(original_bytes)
        manifest.write_bytes(raw)

        report = output / 'review-metrics.json'
        original = report.read_bytes()
        report.write_bytes(original + b' ')
        reject(error=b'independent pin')
        report.unlink()
        reject(error=b'missing')
        target = self.repo / 'metrics-copy'
        target.write_bytes(original)
        report.symlink_to(target)
        reject(error=b'non-regular')
        report.unlink()
        os.mkfifo(report)
        reject(error=b'non-regular')
        report.unlink()
        report.write_bytes(original)
        extra = output / 'metadata-history.json'
        extra.write_text('{}')
        reject(error=b'unexpected')
        extra.unlink()
        alias = self.repo / 'alias'
        alias.symlink_to(output, target_is_directory=True)
        reject(directory=alias)
        parent_alias = self.repo / 'parent-alias'
        parent_alias.symlink_to(self.repo, target_is_directory=True)
        reject(directory=parent_alias / output.name)
        manifest.unlink()
        target = self.repo / 'manifest-copy'
        target.write_bytes(raw)
        manifest.symlink_to(target)
        reject()

    def test_report_file_bounds_reads_and_reauthenticates_manifest_bytes(self):
        with patch.object(sys, 'path', [str(SCRIPT.parent), *sys.path]):
            module = runpy.run_path(str(SCRIPT))
        verify = module['verify_report_file']
        error = module['ReviewInputError']
        raw = b'original'
        pin = hashlib.sha256(raw).hexdigest()

        class TrackedStream(io.BytesIO):
            def __init__(self, contents, replacement=None):
                super().__init__(contents)
                self.replacement = replacement
                self.requests = []

            def fileno(self):
                return 42

            def read(self, size=-1):
                self.requests.append(size)
                return super().read(size)

            def seek(self, offset, whence=0):
                if self.replacement is not None and self.requests:
                    super().seek(0)
                    self.write(self.replacement)
                return super().seek(offset, whence)

        for stream, expected_pin, read_manifest, failure in (
            (TrackedStream(raw), '0' * 64, True, 'independent pin'),
            (TrackedStream(raw, b'replaced'), pin, True, 'independent pin'),
            (TrackedStream(raw + b'growth'), pin, False, 'changed size'),
            (TrackedStream(raw[:-1]), pin, False, 'changed size'),
        ):
            info = SimpleNamespace(st_blocks=1, st_size=len(raw))
            with (patch.dict(verify.__globals__, open_evidence=lambda *a, **kw: stream, HASH_CHUNK_BYTES=3),
                  patch.object(os, 'fstat', return_value=info),
                  patch.object(os, 'lseek', return_value=len(raw))):
                with self.assertRaisesRegex(error, failure):
                    verify(0, 'report', expected_pin, read_manifest=read_manifest)
            self.assertTrue(all(0 < size <= 3 for size in stream.requests[:4]))
            self.assertEqual(stream.requests[4:], [len(raw), 1] if stream.replacement else [])

        for seek_error in (None, OSError(errno.ENOTSUP, 'unsupported')):
            stream = TrackedStream(raw)
            info = SimpleNamespace(st_blocks=0, st_size=len(raw))
            with (patch.dict(verify.__globals__, open_evidence=lambda *a, **kw: stream),
                  patch.object(os, 'fstat', return_value=info),
                  patch.object(os, 'lseek', return_value=len(raw), side_effect=seek_error) as seek):
                self.assertEqual(verify(0, 'manifest.json', pin, read_manifest=True), raw)
                seek.assert_called_once_with(42, 0, os.SEEK_HOLE)

        stream = TrackedStream(b'')
        allocated = SimpleNamespace(st_blocks=128, st_size=64 * 1024)
        with (patch.dict(verify.__globals__, open_evidence=lambda *a, **kw: stream),
              patch.object(os, 'fstat', return_value=allocated),
              patch.object(os, 'lseek', return_value=4096) as seek):
            with self.assertRaisesRegex(error, 'sparse holes'):
                verify(0, 'report', pin)
            seek.assert_called_once_with(42, 0, os.SEEK_HOLE)
            self.assertEqual(stream.requests, [])

        empty = SimpleNamespace(st_blocks=0, st_size=0)
        with (patch.dict(verify.__globals__, open_evidence=lambda *a, **kw: TrackedStream(b'')),
              patch.object(os, 'fstat', return_value=empty),
              patch.object(os, 'lseek') as seek):
            verify(0, 'report', hashlib.sha256(b'').hexdigest())
            seek.assert_not_called()

    def test_export_chain_relocates_exact_private_files_and_replays_both_locators(self):
        first = self.prepare('z-first', self.plan(self.readback('2025-12-01', 'AzureADMyOrg'),
                                                 self.readback('2026-12-10', 'AzureADMultipleOrgs')))
        reviewed = self.review(first, 'a-reviewed', self.decision(
            first[1]['bundleSha256'], self.case(first[0], 'SignInAudience')))
        sources = [(path, receipt['bundleSha256']) for path, receipt in (first, reviewed)]
        flags = [arg for path, pin in sources for arg in ('--round', path, pin)]
        original = self.replay_chain_cli(*flags)
        progress = self.replay_chain_cli('--case-progress', *flags)
        manifest = self.write_chain_manifest('source.json', *((path.name, pin) for path, pin in sources))
        manifest_flags = ('--chain-manifest', manifest, '--chain-manifest-sha256', digest(manifest))
        export = ('export-chain', '--catalog-repo', self.repo, '--output')
        output = self.repo / 'export'
        duplicate = self.repo / 'another-export'
        summary = self.run_command(*export, output, *flags)
        self.assertEqual(summary, self.run_command(*export, duplicate, *manifest_flags))
        relocated = output.rename(self.repo / 'relocated')
        manifest = relocated / summary['manifest']
        document = json.loads(manifest.read_bytes())
        self.assertEqual(manifest.read_bytes(), (duplicate / manifest.name).read_bytes())
        self.assertEqual(manifest.read_bytes(), json.dumps(document, sort_keys=True, separators=(',', ':')).encode())
        self.assertEqual(digest(manifest), summary['manifestSha256'])
        self.assertEqual(document['rounds'], summary['rounds'])
        self.assertEqual(summary['catalogCommits'], [self.pin])
        self.assertEqual({p.name for p in relocated.iterdir()}, {'chain.json', 'round-0001', 'round-0002'})

        exported_flags = []
        for entry, (source, pin) in zip(document['rounds'], sources, strict=True):
            self.assertEqual(entry['sha256'], pin)
            exported = relocated / entry['path']
            inventory = json.loads((source / 'BUNDLE.json').read_bytes())['files']
            names = {'BUNDLE.json', *inventory}
            self.assertEqual({p.relative_to(exported).as_posix() for p in exported.rglob('*') if p.is_file()}, names)
            for name in names:
                self.assertEqual((exported / name).read_bytes(), (source / name).read_bytes())
            exported_flags.extend(('--round', exported, pin))
            source.rename(self.repo / f'moved-{source.name}')
        for path in (relocated, *relocated.rglob('*')):
            self.assertFalse(path.is_symlink())
            self.assertEqual(path.stat().st_mode & 0o777, 0o700 if path.is_dir() else 0o600)
        for locator in (exported_flags, ('--chain-manifest', manifest, '--chain-manifest-sha256', digest(manifest))):
            self.assertEqual(self.replay_chain_cli(*locator), original)
            self.assertEqual(self.replay_chain_cli('--case-progress', *locator), progress)

    def test_export_chain_with_catalog_replays_from_verified_pack_alone(self):
        parent = self.pin
        unrelated = 'unrelated/nested/private.txt'
        supplemental = 'observations/scopes-012345abcdef.json'
        self.write(unrelated, {'unrelated': 'first version'})
        chunk = json.loads((self.repo / 'scopes/chunk-0000.json').read_bytes())
        self.write(supplemental, {**chunk, 'Observations': []})
        (self.repo / supplemental).chmod(0o755)
        symlink = 'scopes/chunk-9999.json'
        (self.repo / symlink).symlink_to('ignored-target')
        self.commit()
        first_commit = self.pin
        first = self.prepare('first', self.plan())
        self.write(unrelated, {'unrelated': 'second version'})
        self.git('add', '--', unrelated)
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-qm', 'Second catalog revision')
        self.pin = self.git('rev-parse', 'HEAD')
        second = self.prepare('second', self.plan(), first)
        decision = self.decision(second[1]['bundleSha256'], self.case(second[0], 'SignInAudience'))
        reviewed = self.review(second, 'reviewed', decision)
        flags = [arg for path, summary in (first, second, reviewed)
                 for arg in ('--round', path, summary['bundleSha256'])]
        original = self.replay_chain_cli(*flags)
        self.write(supplemental, {'uncommitted': True})
        output = self.repo / 'handoff'
        export = ('export-chain', '--catalog-repo', self.repo, '--include-catalog', *flags, '--output')
        summary = self.run_command(*export, output)
        self.assertEqual(summary['catalogCommits'], sorted((first_commit, self.pin)))
        pack = output / 'catalog.pack'
        self.assertEqual(summary['catalogPack'], pack.name)
        self.assertEqual(summary['catalogPackSha256'], digest(pack))
        self.assertEqual(pack.stat().st_mode & 0o777, 0o600)
        self.git('config', 'pack.compression', '0')
        other_repo = self.repo / 'other.git'
        self.git('init', '-q', '--bare', other_repo)
        broken_global = self.repo / 'broken.gitconfig'
        broken_global.write_text('[unterminated\n')
        inherited_git = dict(os.environ, GIT_DIR=str(other_repo), GIT_CONFIG_GLOBAL=str(broken_global))
        duplicate = self.repo / 'duplicate'
        self.assertEqual(self.run_command(*export, duplicate, env=inherited_git), summary)
        self.assertEqual((duplicate / pack.name).read_bytes(), pack.read_bytes())
        self.run_command(*export, output, ok=False)
        self.assertEqual(digest(pack), summary['catalogPackSha256'])
        self.assertEqual(list(self.repo.glob('.tokenforge-review-*')), [])

        scratch = self.repo / 'imports'
        scratch.mkdir()
        keep = scratch / 'keep'
        keep.mkdir()
        pack_flags = ('--catalog-pack', pack, '--catalog-pack-sha256', summary['catalogPackSha256'])
        manifest = output / summary['manifest']
        manifest_flags = ('--chain-manifest', manifest, '--chain-manifest-sha256', summary['manifestSha256'])
        self.assertEqual(self.replay_chain_cli(*manifest_flags, local_repo=False), original)
        env = dict(inherited_git, TMPDIR=str(scratch))
        for mode in ((), ('--case-progress',), ('--review-metrics',), ('--metadata-app', APP),
                     ('--case-history', f'{APP}/SignInAudience'),
                     ('--case-history', f'{APP}/SignInAudience', '--case-history', f'{APP}/PublicClient'),
                     ('--metadata-app', APP, '--metadata-field', 'SignInAudience')):
            expected_receipt = self.replay_chain_cli(*mode, *flags)
            self.assertEqual(self.replay_chain_cli(*mode, *manifest_flags), expected_receipt)
            for locator in (flags, manifest_flags):
                self.assertEqual(self.replay_chain_cli(*mode, *locator, *pack_flags, local_repo=False, env=env),
                                 expected_receipt)
                self.assertEqual(list(scratch.iterdir()), [keep])
        self.assertEqual(digest(pack), summary['catalogPackSha256'])
        self.assertEqual(digest(manifest), summary['manifestSha256'])
        self.replay_chain_cli(*manifest_flags, *pack_flags, status=2, error=b'not allowed with argument')
        self.replay_chain_cli(*manifest_flags, '--catalog-pack', pack, local_repo=False,
                              status=2, error=b'Supply --catalog-pack with')
        self.replay_chain_cli(*manifest_flags, *pack_flags[2:], local_repo=False,
                              status=2, error=b'Supply --catalog-pack with')
        self.replay_chain_cli(*flags[:-1], '0' * 64, *pack_flags, local_repo=False, env=env,
                              status=1, error=b'Evidence digest does not match')
        self.assertEqual(list(scratch.iterdir()), [keep])

        # Import separately to inspect the exact objects.
        imported = self.repo / 'inspect.git'
        self.git('init', '-q', '--bare', '--object-format=sha1', '--template=', imported)
        with pack.open('rb') as source:
            subprocess.run(['git', '-C', imported, 'index-pack', '--stdin', '--fsck-objects'],
                           stdin=source, stdout=subprocess.DEVNULL, check=True, timeout=10)

        def imported_git(*args):
            return subprocess.check_output(['git', '-C', imported, *args], timeout=10).decode().splitlines()

        self.assertEqual(imported_git('for-each-ref'), [])
        selected = {'applications.json', 'applications.non-verified.json', 'applications.verified-evidence.json',
                    'scopes/chunk-0000.json', 'scopes/chunk-0001.json', supplemental}
        expected = {first_commit, self.pin}
        for commit in (first_commit, self.pin):
            expected.add(self.git('rev-parse', f'{commit}^{{tree}}'))
            expected.update(self.git('rev-parse', f'{commit}:{path}') for path in selected)
            expected.update(self.git('ls-tree', '-r', '-d', '--object-only', commit).splitlines())
        actual = set(imported_git('cat-file', '--batch-all-objects', '--batch-check=%(objectname)'))
        self.assertEqual(actual, expected)
        self.assertNotIn(parent, actual)
        self.assertNotIn(self.git('rev-parse', f'{self.pin}:{unrelated}'), actual)
        self.assertNotIn(self.git('rev-parse', f'{self.pin}:{symlink}'), actual)

    def test_replay_chain_refuses_unsafe_pack_inputs_and_cleans_scratch(self):
        bundle, summary = self.prepare('first', self.plan())
        manifest = self.write_chain_manifest('chain.json', (bundle.name, summary['bundleSha256']))
        locator = ('--chain-manifest', manifest, '--chain-manifest-sha256')
        pack = self.repo / 'input.pack'
        pack.write_bytes(b'PACK\x00\x00\x00\x02\x00\x00\x00\x01' + bytes(20))
        symlink = self.repo / 'linked.pack'
        symlink.symlink_to(pack)
        fifo = self.repo / 'pipe.pack'
        os.mkfifo(fifo)
        oversized = self.repo / 'oversized.pack'
        with oversized.open('wb') as stream:
            stream.truncate(512 * 1024 * 1024 + 1)
        bad_header = self.repo / 'bad-header.pack'
        bad_header.write_bytes(bytes(32))
        too_many_objects = self.repo / 'too-many-objects.pack'
        too_many_objects.write_bytes(pack.read_bytes()[:8] + (25_001).to_bytes(4, 'big') + bytes(20))
        scratch = self.repo / 'scratch'
        scratch.mkdir()
        fake_bin = self.repo / 'fake-bin'
        fake_bin.mkdir()
        git = fake_bin / 'git'
        git_touched = fake_bin / 'invoked'
        git.write_text('#!/bin/sh\ntouch "${0%/*}/invoked"\nexit 1\n')
        git.chmod(0o700)
        env = dict(os.environ, TMPDIR=str(scratch))
        no_git = dict(env, PATH=f"{fake_bin}{os.pathsep}{env['PATH']}")
        invalid = (
            (pack, '0' * 64, '0' * 64, b'Chain manifest: Evidence digest does not match'),
            (pack, '0' * 64, digest(manifest), b'Catalog pack SHA-256 does not match'),
            (pack, 'bad', digest(manifest), b'Catalog pack requires a lowercase SHA-256 pin'),
            (symlink, digest(pack), digest(manifest), b'bounded regular file'),
            (fifo, digest(pack), digest(manifest), b'bounded regular file'),
            (oversized, digest(pack), digest(manifest), b'bounded regular file'),
            (bad_header, digest(bad_header), digest(manifest), b'invalid Git pack header'),
            (too_many_objects, digest(too_many_objects), digest(manifest), b'object count limit'),
        )
        for path, pin, manifest_pin, error in invalid:
            with self.subTest(path=path.name, error=error):
                self.replay_chain_cli(*locator, manifest_pin, '--catalog-pack', path, '--catalog-pack-sha256', pin,
                                      local_repo=False, env=no_git, status=1, error=error)
                self.assertFalse(git_touched.exists())
                self.assertEqual(list(scratch.iterdir()), [])
        self.replay_chain_cli(*locator, digest(manifest), '--catalog-pack', pack, '--catalog-pack-sha256',
                              digest(pack), local_repo=False, env=env, status=1, error=b'Could not index the catalog pack')
        self.assertEqual(list(scratch.iterdir()), [])

    def test_export_chain_refuses_invalid_inputs_and_preserves_existing_output(self):
        first, first_summary = self.prepare('first', self.plan())
        second, second_summary = self.prepare('second', self.plan(), (first, first_summary))
        initial = ('--round', first, first_summary['bundleSha256'])
        later = ('--round', second, second_summary['bundleSha256'])
        export = ('export-chain', '--catalog-repo', self.repo, '--output')
        existing = self.repo / 'existing'
        existing.mkdir()
        marker = existing / 'keep'
        marker.write_bytes(b'unchanged')
        self.run_command(*export, existing, *initial, *later, ok=False)
        self.assertEqual(list(existing.iterdir()), [marker])
        self.assertEqual(marker.read_bytes(), b'unchanged')
        self.run_command(*export, first / 'snapshot' / '..' / 'nested', *initial, *later, ok=False)
        self.assertFalse((first / 'nested').exists())
        self.assertTrue(self.replay_chain_cli(*initial, *later))

        output = self.repo / 'blocked'
        alias = self.repo / 'linked-round'
        alias.symlink_to(first, target_is_directory=True)
        self.run_command(*export, output, '--round', alias, initial[-1], *later, ok=False)
        self.run_command(*export, alias, *initial, *later, ok=False)
        self.assertEqual(alias.readlink(), first)
        manifest = self.write_chain_manifest('source.json', (first.name, initial[-1]), (second.name, later[-1]))
        self.run_command(*export, output, '--chain-manifest', manifest, '--chain-manifest-sha256',
                         '0' * 64, ok=False)
        missing = ('--round', self.repo / 'missing', later[-1])
        for flags in (later, (*initial, *missing), (*initial, '--round', second, '0' * 64)):
            self.run_command(*export, output, *flags, ok=False)
            self.assertFalse(output.exists())
        (second / 'cases.json').write_bytes(b'damaged later round')
        self.run_command(*export, output, *initial, *later, ok=False)
        self.assertFalse(output.exists())
        self.assertEqual(list(self.repo.glob('.tokenforge-review-*')), [])

    def test_export_chain_rolls_back_read_failure_and_never_replaces_racing_output(self):
        first, first_summary = self.prepare('first', self.plan())
        second, second_summary = self.prepare('second', self.plan(), (first, first_summary))
        rounds = [(first, first_summary['bundleSha256']), (second, second_summary['bundleSha256'])]
        with patch.object(sys, 'path', [str(SCRIPT.parent), *sys.path]):
            module = runpy.run_path(str(SCRIPT))
        export_chain = module['export_chain']
        open_evidence = module['open_evidence']
        output = self.repo / 'blocked'

        def unreadable_during_copy(path, limit, **kwargs):
            if path == second / 'cases.json' and list(self.repo.glob('.tokenforge-review-*/round/round-0001')):
                raise OSError('injected copy read failure')
            return open_evidence(path, limit, **kwargs)

        with patch.dict(export_chain.__globals__, open_evidence=unreadable_during_copy):
            with self.assertRaisesRegex(OSError, 'injected copy read failure'):
                export_chain(self.repo, rounds, output)
        self.assertFalse(output.exists())
        self.assertEqual(list(self.repo.glob('.tokenforge-review-*')), [])

        with patch.dict(export_chain.__globals__, MAX_PACK_BYTES=1):
            with self.assertRaisesRegex(module['ReviewInputError'], 'uncompressed size limit'):
                export_chain(self.repo, rounds, output, include_catalog=True)
        self.assertFalse(output.exists())
        self.assertEqual(list(self.repo.glob('.tokenforge-review-*')), [])

        def competing_output(stage, destination):
            destination.mkdir()
            module['promote_output'](stage, destination)

        with patch.dict(export_chain.__globals__, promote_output=competing_output):
            with self.assertRaises(FileExistsError):
                export_chain(self.repo, rounds, output, include_catalog=True)
        self.assertEqual(list(output.iterdir()), [])
        self.assertEqual(list(self.repo.glob('.tokenforge-review-*')), [])

    def test_chain_manifest_relocation_preserves_order_and_receipt_bytes(self):
        first = self.prepare('first', self.plan(self.readback('2025-12-01', 'AzureADMyOrg'),
                                               self.readback('2026-12-10', 'AzureADMultipleOrgs')))
        case = self.case(first[0], 'SignInAudience')
        reviewed = self.review(first, 'reviewed', self.decision(first[1]['bundleSha256'], case))
        expected = self.replay_chain_cli('--round', first[0], first[1]['bundleSha256'],
                                         '--round', reviewed[0], reviewed[1]['bundleSha256'])
        rounds = [('rounds/z-first', first[1]['bundleSha256']), ('rounds/a-reviewed', reviewed[1]['bundleSha256'])]
        manifest = self.write_chain_manifest('tree/chain.json', *rounds)
        for (source, _), (locator, _) in zip((first, reviewed), rounds):
            target = manifest.parent / locator
            target.parent.mkdir(exist_ok=True)
            source.rename(target)
        pin = digest(manifest)
        self.assertEqual(self.replay_chain_cli('--chain-manifest', manifest, '--chain-manifest-sha256', pin), expected)
        relocated = self.repo / 'relocated tree'
        manifest.parent.rename(relocated)
        moved = relocated / manifest.name
        self.assertEqual(self.replay_chain_cli('--chain-manifest', moved.relative_to(self.repo),
                                              '--chain-manifest-sha256', pin), expected)
        self.assertEqual([row['bundleSha256'] for row in json.loads(expected)['rounds']], [pin for _, pin in rounds])
        self.write_chain_manifest(moved, *reversed(rounds))
        self.replay_chain_cli('--chain-manifest', moved, '--chain-manifest-sha256', digest(moved),
                              status=1, error=b'directly follow its supplied predecessor')

    def test_chain_manifest_rejects_tampering_and_invalid_invocations(self):
        bundle, summary = self.prepare('round', self.plan())
        pin = summary['bundleSha256']
        manifest = self.write_chain_manifest('chain.json', (bundle.name, pin))
        args = ('--chain-manifest', manifest, '--chain-manifest-sha256')
        original = manifest.read_bytes()
        manifest.write_bytes(original + b'\n')
        self.replay_chain_cli(*args, hashlib.sha256(original).hexdigest(), status=1,
                              error=b'Chain manifest: Evidence digest does not match')
        self.replay_chain_cli(*args, 'bad', status=1, error=b'Chain manifest: Evidence digest does not match')
        self.replay_chain_cli('--chain-manifest', manifest, status=2, error=b'Supply --chain-manifest with')
        self.replay_chain_cli('--round', bundle, pin, '--chain-manifest-sha256', digest(manifest),
                              status=2, error=b'Supply --chain-manifest with')
        self.replay_chain_cli('--round', bundle, pin, *args, digest(manifest),
                              status=2, error=b'not allowed with argument')
        document = json.loads(original)
        for raw, error in (
            (original.replace(b'"schemaVersion": 1', b'"schemaVersion": 1, "schemaVersion": 1'), b'strict UTF-8 JSON'),
            (original.decode().encode('utf-16'), b'strict UTF-8 JSON'),
            (json.dumps(dict(document, schemaVersion=True)).encode(), b'Invalid TokenForge'),
            (json.dumps(dict(document, extra=1)).encode(), b'Invalid TokenForge'),
            (json.dumps(dict(document, rounds=[])).encode(), b'nonempty ordered rounds array'),
        ):
            with self.subTest(raw=raw):
                manifest.write_bytes(raw)
                self.replay_chain_cli(*args, digest(manifest), status=1, error=error)
        self.write_chain_manifest(manifest, (bundle.name, pin.upper()))
        self.replay_chain_cli(*args, digest(manifest), status=1, error=b'exact SHA-256 pin')
        self.write_chain_manifest(manifest, (bundle.name, pin))
        sealed = bundle / 'BUNDLE.json'
        sealed.write_bytes(sealed.read_bytes() + b'\n')
        self.replay_chain_cli(*args, digest(manifest), status=1, error=b'Evidence digest does not match')

    def test_chain_reuses_only_predecessor_evidence_and_checks_each_decision_round(self):
        first = self.prepare('first', self.plan())
        reviewed = self.review(first, 'reviewed', self.decision(
            first[1]['bundleSha256'], self.case(first[0], 'SignInAudience')))
        final, summary = self.review(reviewed, 'final', self.decision(
            reviewed[1]['bundleSha256'], self.case(reviewed[0], 'SignInAudience'), 'needsFollowup'))
        rounds = [(root, receipt['bundleSha256']) for root, receipt in (first, reviewed)]
        receipt_path = final / 'BUNDLE.json'
        original = receipt_path.read_bytes()
        with patch.object(sys, 'path', [str(SCRIPT.parent), *sys.path]):
            module = runpy.run_path(str(SCRIPT))
        compare_tool = module['compare_tool']
        replay = module['replay_chain']
        with patch.object(compare_tool, 'summarize_indexed', wraps=compare_tool.summarize_indexed) as compare:
            result = replay(self.repo, [*rounds, (final, summary['bundleSha256'])])
            self.assertEqual(result['rounds'][-1]['caseCounts']['needsFollowup'], 1)
            self.assertEqual(compare.call_count, 1)
            module['verify_bundle'](final, summary['bundleSha256'])
            self.assertEqual(compare.call_count, 2)

        for name, change, reseal, error, comparisons in (
            ('snapshot/applications.json', lambda raw: raw + b'\n', False, 'pinned manifest', 1),
            ('comparison.json', lambda raw: raw + b'\n', True, 'preserve the preceding', 2),
            ('BUNDLE.json', lambda row: row.update(previousBundleSha256='0' * 64), True, 'directly follow', 2),
            ('BUNDLE.json', lambda row: row.update(decisionSha256='0' * 64), True, 'decision pin', 1),
            ('BUNDLE.json', lambda row: row.update(catalogCommit='0' * 40), True, 'audit bindings', 1),
            ('BUNDLE.json', lambda row: row['caseCounts'].update(open=0), True, 'case counts', 1),
            ('BUNDLE.json', lambda raw: raw + b'\n', False, 'independent pin', 1),
            ('cases.json', lambda rows: rows[0].update(evidenceSha256='0' * 64), True, 'active cases', 1),
            ('cases.json', lambda rows: rows[0].update(history=[]), True, 'cases and history', 1),
            ('review-decisions.json', lambda row: row.update(bundleSha256='0' * 64),
             True, 'exact input bundle', 1),
        ):
            with self.subTest(name=name, error=error):
                path = final / name
                raw = path.read_bytes()
                receipt = json.loads(original)
                try:
                    if name in ('snapshot/applications.json', 'comparison.json') or not reseal:
                        path.write_bytes(change(raw))
                    else:
                        document = json.loads(raw)
                        change(document)
                        path.write_text(json.dumps(document))
                    if reseal and name != 'BUNDLE.json':
                        receipt['files'][name] = digest(path)
                        if name == 'review-decisions.json':
                            receipt['decisionSha256'] = receipt['files'][name]
                        receipt_path.write_text(json.dumps(receipt))
                    pin = digest(receipt_path) if reseal else summary['bundleSha256']
                    with patch.object(compare_tool, 'summarize_indexed',
                                      wraps=compare_tool.summarize_indexed) as compare:
                        with self.assertRaisesRegex(module['ReviewInputError'], error):
                            replay(self.repo, [*rounds, (final, pin)])
                        self.assertEqual(compare.call_count, comparisons)
                finally:
                    path.write_bytes(raw)
                    receipt_path.write_bytes(original)

    def test_chain_reuses_catalog_inventory_only_until_commit_changes(self):
        initial_commit = self.pin
        first = self.prepare('first-inventory', self.plan(self.readback('2026-12-10', 'AzureADMyOrg')))
        reviewed = self.review(first, 'reviewed-inventory', self.decision(
            first[1]['bundleSha256'], self.case(first[0], 'PublicClient')))
        second = self.prepare('second-inventory', self.plan(
            self.readback('2026-12-11', 'AzureADMultipleOrgs')), reviewed)

        catalog = json.loads((self.repo / 'applications.json').read_bytes())
        claim, = catalog['Applications'][APP]['Records']['Discovery///']['Attributes']['SourceClaims']
        claim['Name'] = 'A new catalog name'
        self.write('applications.json', catalog)
        self.commit()
        advanced_commit = self.pin
        advanced = self.prepare('advanced-inventory', self.plan(), second)
        self.pin = initial_commit
        reentered = self.prepare('reentered-inventory', self.plan(), advanced)
        rounds = [(root, receipt['bundleSha256']) for root, receipt in
                  (first, reviewed, second, advanced, reentered)]

        with patch.object(sys, 'path', [str(SCRIPT.parent), *sys.path]):
            module = runpy.run_path(str(SCRIPT))
        audit = module['audit_tool']
        runner = module['replay_chain'].__globals__
        read_bytes = Mock(wraps=runner['file_bytes'])
        with patch.object(audit, '_build_token_inventory_with_catalog',
                          wraps=audit._build_token_inventory_with_catalog) as build, \
                patch.dict(runner, file_bytes=read_bytes):
            same_commit = module['replay_chain'](self.repo, rounds[:3])
            self.assertEqual(build.call_count, 1)
            self.assertNotEqual(same_commit['rounds'][0]['auditSha256'],
                                same_commit['rounds'][2]['auditSha256'])
            inputs = {'plan.json', 'baseline.json', 'comparison.json'}
            reads = [call.args for call in read_bytes.call_args_list if call.args[0].name in inputs]
            self.assertCountEqual(
                reads,
                [(root / name, runner['MAX_RECEIPT'] if name == 'plan.json' else runner['MAX_FILE'],
                  digest(root / name))
                 for root, names in ((first[0], inputs), (reviewed[0], {'plan.json'}),
                                     (second[0], inputs - {'baseline.json'}))
                 for name in names],
            )
            build.reset_mock()
            result = module['replay_chain'](self.repo, rounds)
            self.assertEqual([call.args[0].commit for call in build.call_args_list],
                             [initial_commit, advanced_commit, initial_commit])
            self.assertEqual([row['auditSha256'] for row in result['rounds']],
                             [digest(root / 'audit.json') for root, _ in rounds])
            build.reset_mock()
            module['export_chain'](self.repo, rounds[:3], self.repo / 'inventory-export')
            self.assertEqual(build.call_count, 1)

    def test_chain_manifest_rejects_absolute_parent_and_symlink_paths(self):
        bundle, summary = self.prepare('outside', self.plan())
        pin = summary['bundleSha256']
        directory = self.repo / 'tree'
        directory.mkdir()
        (directory / 'leaf-link').symlink_to(bundle, target_is_directory=True)
        (directory / 'parent-link').symlink_to(self.repo, target_is_directory=True)
        for locator, error in (
            (str(bundle), b'relative directory path'),
            ('../outside', b'relative directory path'),
            ('child/../round', b'relative directory path'),
            ('C:/outside', b'relative directory path'),
            (r'..\outside', b'relative directory path'),
            ('', b'relative directory path'),
            ('leaf-link', b'without symlinks'),
            ('parent-link/outside', b'without symlinks'),
            ('missing', b'directory could not be read'),
        ):
            with self.subTest(locator=locator):
                manifest = self.write_chain_manifest(directory / 'chain.json', (locator, pin))
                self.replay_chain_cli('--chain-manifest', manifest, '--chain-manifest-sha256', digest(manifest),
                                      status=1, error=error)

    def test_exact_case_batch_browsing(self):
        bundle, summary = self.prepare('browse', self.plan(
            self.readback('2025-12-01', 'AzureADMyOrg'),
            self.readback('2026-12-10', 'AzureADMultipleOrgs'),
        ))
        pin = summary['bundleSha256']
        cases_path = bundle / 'cases.json'
        rows = json.loads(cases_path.read_bytes())
        first, second = rows[:2]
        miss = f'{APP}/not-a-field'
        read = (sys.executable, '-B', SCRIPT, 'cases', '--bundle', bundle, '--bundle-sha256', pin)
        metadata = {'catalogCommit': self.pin, 'bundleSha256': pin}

        def lookup(*args, status=0):
            result = subprocess.run([*read, *args], cwd=self.repo, capture_output=True, timeout=25)
            self.assertEqual(result.returncode, status, result.stderr.decode())
            if status:
                self.assertEqual(result.stdout, b'')
            return result.stdout

        for case_id, row in ((first['caseId'], first), (miss, None)):
            expected = (json.dumps({**metadata, 'case': row}, sort_keys=True, indent=2) + '\n').encode()
            self.assertEqual(lookup('--case-id', case_id), expected)
            self.assertEqual(lookup('--case-id', case_id, '--offset', '0', '--limit', '25'), expected)
        self.assertEqual(lookup('--case-id', '', '--limit', '1'), lookup('--limit', '1'))

        batch = ('--case-id', second['caseId'], '--case-id', miss, '--case-id', first['caseId'],
                 '--case-id', second['caseId'])
        self.assertEqual(json.loads(lookup(*batch)), {**metadata, 'cases': [second, None, first, second]})
        self.assertEqual(json.loads(lookup(*('--case-id', miss) * 25)), {**metadata, 'cases': [None] * 25})
        for conflict in (('--state', 'open'), ('--reason', 'conflict'), ('--field', 'SignInAudience'),
                         ('--actionable',), ('--offset', '0'), ('--limit', '25'),
                         ('--previous-candidate', ''), ('--previous-candidate-sha256', ''),
                         ('--actionable', '--previous-candidate', 'unused',
                          '--previous-candidate-sha256', pin), ('--output', 'unused'),
                         ('--case-id', ''), ('--case-id',)):
            with self.subTest(conflict=conflict):
                lookup(*batch, *conflict, status=2)
        lookup(*('--case-id', miss) * 26, status=2)

        cases_path.write_bytes(cases_path.read_bytes() + b'\n')
        lookup(*batch, status=1)

    def test_prepare_and_review_preserve_history_and_reopen_on_new_evidence(self):
        old = self.readback('2025-12-01', 'AzureADMyOrg')
        current = self.readback('2026-12-10', 'AzureADMultipleOrgs')
        first = self.prepare('first', self.plan(old, current))
        again = self.prepare('again', self.repo / 'plan.json')
        self.assertEqual(first[1], again[1])
        self.assertEqual((first[0] / 'audit.json').read_bytes(), (again[0] / 'audit.json').read_bytes())
        audited = self.case(first[0], 'SignInAudience')
        self.assertEqual((audited['reason'], audited['state']), ('conflict', 'open'))
        read = ('cases', '--bundle', first[0], '--bundle-sha256', first[1]['bundleSha256'])
        page = self.run_command(*read, '--limit', '1')
        self.assertEqual(page['cases'][0]['caseId'], audited['caseId'])
        self.assertNotIn('metadata', page['cases'][0])
        self.assertEqual(page['nextOffset'], 1)
        self.assertEqual(self.run_command(*read, '--case-id', audited['caseId'])['case'], audited)
        self.assertIsNone(self.run_command(*read, '--case-id', f'{APP}/not-a-field')['case'])
        decision = self.decision(first[1]['bundleSha256'], audited)
        reviewed = self.review(first, 'reviewed', decision)
        self.assertEqual(self.case(reviewed[0], 'SignInAudience')['state'], 'acknowledged')
        self.assertEqual(audited, self.case(first[0], 'SignInAudience'))
        self.run_command('verify', '--bundle', reviewed[0], '--bundle-sha256', reviewed[1]['bundleSha256'])

        next_round = self.prepare('carried', self.plan(), reviewed)
        carried = self.case(next_round[0], 'SignInAudience')
        self.assertEqual(carried['state'], 'acknowledged')
        self.assertEqual(carried['evidenceSha256'], audited['evidenceSha256'])
        self.assertEqual(len(carried['history']), 1)
        for round_path, round_receipt in (reviewed, next_round):
            replay = self.run_command('replay', '--catalog-repo', self.repo, '--bundle', round_path,
                                      '--bundle-sha256', round_receipt['bundleSha256'])
            self.assertEqual(replay['auditSha256'], digest(round_path / 'audit.json'))
        new = self.readback('2026-12-12', 'AzureADandPersonalMicrosoftAccount', [])
        refreshed = self.prepare('refreshed', self.plan(new), next_round)
        reopened = self.case(refreshed[0], 'SignInAudience')
        self.assertEqual(reopened['state'], 'open')
        self.assertNotEqual(reopened['evidenceSha256'], audited['evidenceSha256'])
        self.assertEqual(reopened['history'], carried['history'])
        self.assertEqual(self.case(refreshed[0], 'IdentifierUris')['state'], 'cleared')
        self.run_command('draft-decisions', '--bundle', refreshed[0], '--bundle-sha256',
                         refreshed[1]['bundleSha256'], '--decided-on', '2026-12-12', '--decision',
                         self.case(refreshed[0], 'IdentifierUris')['caseId'], 'open', 'Check again.', ok=False)

        stale = self.decision(refreshed[1]['bundleSha256'], audited)
        rejected, _ = self.review(refreshed, 'rejected', stale, ok=False)
        self.assertFalse(rejected.exists())
        chain = ('replay-chain', '--catalog-repo', self.repo)
        round_args = [('--round', path, receipt['bundleSha256'])
                      for path, receipt in (first, reviewed, next_round, refreshed)]
        full_chain = (*chain, *(value for flags in round_args for value in flags))
        replayed = self.run_command(*full_chain)
        self.assertEqual(replayed, self.run_command(*full_chain))
        self.assertEqual(replayed['seedAuditSha256'], digest(first[0] / 'baseline.json'))
        self.assertEqual([row['bundleSha256'] for row in replayed['rounds']], [entry[2] for entry in round_args])
        self.assertEqual(replayed['rounds'][1]['decisionSha256'], digest(reviewed[0] / 'review-decisions.json'))
        self.assertEqual(replayed['rounds'][3]['casesSha256'], digest(refreshed[0] / 'cases.json'))
        self.run_command(*chain, *round_args[0], *round_args[2], ok=False)
        self.run_command(*chain, *round_args[1], ok=False)

        cases = json.loads((reviewed[0] / 'cases.json').read_bytes())
        acknowledged = next(row for row in cases if row['caseId'] == audited['caseId'])
        acknowledged['history'][-1]['reason'] = 'A replacement reason absent from the sealed decision.'
        (reviewed[0] / 'cases.json').write_text(json.dumps(cases))
        outer = reviewed[0] / 'BUNDLE.json'
        altered = json.loads(outer.read_bytes())
        altered['files']['cases.json'] = digest(reviewed[0] / 'cases.json')
        outer.write_text(json.dumps(altered))
        self.run_command('verify', '--bundle', reviewed[0], '--bundle-sha256', digest(outer))
        result = subprocess.run([sys.executable, '-B', SCRIPT, *chain, *round_args[0], '--round', reviewed[0],
                                 digest(outer)], capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'Review cases and history do not reproduce', result.stderr)
        self.assertFalse(result.stdout)
        output = self.repo / 'forged-export'
        self.run_command('export-chain', '--catalog-repo', self.repo, '--output', output,
                         *round_args[0], '--round', reviewed[0], digest(outer), ok=False)
        self.assertFalse(output.exists())

    def test_draft_explicit_decisions_then_review_and_replay(self):
        bundle, receipt = self.prepare('prepared', self.plan(
            self.readback('2025-12-01', 'AzureADMyOrg'),
            self.readback('2026-12-10', 'AzureADMultipleOrgs'),
        ))
        pin = receipt['bundleSha256']
        first, second = json.loads((bundle / 'cases.json').read_bytes())[:2]
        first_args = ('--decision', first['caseId'], 'acknowledged', 'Preserve the conflicting claims.')
        second_args = ('--decision', second['caseId'], 'needsFollowup', 'Check the remaining evidence.')
        command = (sys.executable, '-B', SCRIPT, 'draft-decisions', '--bundle', bundle)

        def run_draft(*arguments, pin=pin, status=0):
            result = subprocess.run([*command, '--bundle-sha256', pin, *arguments],
                                    cwd=self.repo, capture_output=True, timeout=25)
            self.assertEqual(result.returncode, status, result.stderr.decode())
            if status:
                self.assertEqual(result.stdout, b'')
            else:
                self.assertEqual(result.stderr, b'')
            return result.stdout

        def inputs():
            paths = [*bundle.rglob('*'), self.repo / 'plan.json', self.repo / 'capture.json', self.baseline]
            return {path: digest(path) for path in paths if path.is_file()}

        original = inputs()
        date_args = ('--decided-on', '2026-12-13')
        raw = run_draft(*date_args, *second_args, *first_args)
        self.assertEqual(json.loads(raw), {
            'format': 'TokenForgeCatalogReviewDecisions', 'schemaVersion': 1,
            'bundleSha256': pin, 'decidedOn': date_args[1], 'decisions': [
                {'caseId': row['caseId'], 'evidenceSha256': row['evidenceSha256'],
                 'state': args[2], 'reason': args[3]}
                for row, args in ((second, second_args), (first, first_args))
            ],
        })
        for invalid in (('--decision', f'{APP}/not-a-field', 'open', 'Unknown case.'),
                        ('--decision', '', 'open', 'Missing case ID.'),
                        first_args, (*second_args[:2], 'cleared', second_args[3]),
                        (*second_args[:3], '   ')):
            with self.subTest(invalid=invalid):
                run_draft(*date_args, *first_args, *invalid, status=1)
        run_draft('--decided-on', '2026-12-11', *first_args, status=1)
        run_draft('--decided-on', '20261213', *first_args, status=1)
        run_draft(*date_args, status=2)
        run_draft(*first_args, status=2)
        run_draft(*date_args, *(first_args * 26), status=2)
        run_draft(*date_args, *first_args, pin='0' * 64, status=1)
        self.assertEqual(inputs(), original)

        tampered = bundle / 'baseline.json'
        baseline_raw = tampered.read_bytes()
        tampered.write_bytes(baseline_raw + b'\n')
        run_draft(*date_args, *first_args, status=1)
        tampered.write_bytes(baseline_raw)

        draft = self.repo / 'draft.json'
        draft.write_bytes(raw)
        reviewed, reviewed_receipt = self.review((bundle, receipt), 'reviewed', draft)
        reviewed_pin = reviewed_receipt['bundleSha256']
        self.assertEqual((reviewed / 'review-decisions.json').read_bytes(), raw)
        rows = {row['caseId']: row for row in json.loads((reviewed / 'cases.json').read_bytes())}
        self.assertEqual(rows[first['caseId']]['state'], 'acknowledged')
        self.assertEqual(rows[second['caseId']]['state'], 'needsFollowup')
        self.run_command('draft-decisions', '--bundle', reviewed, '--bundle-sha256', reviewed_pin,
                         '--decided-on', '2026-12-12', *first_args, ok=False)
        replayed = json.loads(self.replay_chain_cli('--round', bundle, pin, '--round', reviewed, reviewed_pin))
        self.assertEqual(replayed['rounds'][-1]['decisionSha256'], digest(draft))
        self.assertEqual(replayed['rounds'][-1]['casesSha256'], digest(reviewed / 'cases.json'))
        self.assertEqual(draft.read_bytes(), raw)
        self.assertEqual(inputs(), original)

    def test_case_progress_from_verified_prepared_and_decision_rounds(self):
        old = self.readback('2025-12-01', 'AzureADMyOrg')
        current = self.readback('2026-12-10', 'AzureADMultipleOrgs')
        first = self.prepare('first', self.plan(old, current))
        audience = self.case(first[0], 'SignInAudience')
        decision = self.decision(first[1]['bundleSha256'], audience)
        reviewed = self.review(first, 'reviewed', decision)
        decision = self.decision(reviewed[1]['bundleSha256'], audience)
        document = json.loads(decision.read_bytes())
        document['decidedOn'] = '2026-12-13'
        self.write(decision.name, document)
        reaffirmed = self.review(reviewed, 'reaffirmed', decision)
        carried = self.prepare('carried', self.plan(as_of='2026-12-14'), reaffirmed)
        fresh = self.readback('2026-12-14', 'AzureADandPersonalMicrosoftAccount', [])
        refreshed = self.prepare('refreshed', self.plan(fresh, as_of='2026-12-15'), carried)
        stale = self.prepare('stale', self.plan(as_of='2027-12-15'), refreshed)

        scope_paths = list((self.repo / 'scopes').glob('*.json'))
        original = {path: path.read_bytes() for path in scope_paths}
        for path in scope_paths:
            export = json.loads(original[path])
            export['Observations'] = [row for row in export['Observations'] if row['ClientId'] != APP]
            self.write(path, export)
        self.commit()
        outside = self.prepare('outside', self.plan(as_of='2027-12-16'), stale)
        for path, raw in original.items():
            path.write_bytes(raw)
        self.commit()
        returned = self.prepare('returned', self.plan(as_of='2027-12-17'), outside)

        chain = (first, reviewed, reaffirmed, carried, refreshed, stale, outside, returned)
        rounds = [(path, receipt['bundleSha256']) for path, receipt in chain]
        flags = [value for path, pin in rounds for value in ('--round', path, pin)]
        manifest = self.write_chain_manifest('chain.json', *((path.name, pin) for path, pin in rounds))
        manifest_flags = ('--chain-manifest', manifest, '--chain-manifest-sha256', digest(manifest))
        before = {path: digest(path) for root, _ in rounds for path in root.rglob('*') if path.is_file()}
        report = self.replay_chain_cli('--case-progress', *flags)
        self.assertEqual(report, self.replay_chain_cli('--case-progress', *manifest_flags))
        legacy = self.replay_chain_cli(*flags)
        self.assertEqual(legacy, self.replay_chain_cli(*manifest_flags))
        self.assertEqual(before, {path: digest(path) for path in before})

        progress = json.loads(report)
        self.assertEqual(progress['format'], 'TokenForgeCatalogReviewChainCaseProgress')
        prepared, review, repeat, carry, refresh, aged, exit_round, reentry = progress['rounds']
        self.assertEqual([row['kind'] for row in progress['rounds']],
                         ['prepared', 'decision', 'decision', 'prepared', 'prepared', 'prepared',
                          'prepared', 'prepared'])
        self.assertEqual(prepared['evidenceTransitions']['new'], prepared['caseCounts']['open'])
        self.assertEqual((review['asOf'], review['decidedOn']), ('2026-12-12', '2026-12-12'))
        self.assertEqual((repeat['asOf'], repeat['decidedOn']), ('2026-12-12', '2026-12-13'))
        self.assertEqual(review['reviewerStateTransitions'], {'open': {'acknowledged': 1}})
        self.assertEqual((repeat['reviewerStateTransitions'], repeat['reaffirmed']), ({}, 1))
        self.assertEqual(review['decisionSha256'], digest(reviewed[0] / 'review-decisions.json'))
        self.assertEqual(carry['evidenceTransitions']['unchanged'], prepared['caseCounts']['open'])
        self.assertEqual(refresh['evidenceTransitions']['changed'], 1)
        self.assertEqual(refresh['evidenceTransitions']['reopened'], 1)
        self.assertEqual(refresh['evidenceTransitions']['resolved'], 1)
        self.assertEqual(aged['evidenceTransitions']['reentered'], 1)
        self.assertEqual(exit_round['evidenceTransitions']['leftCohort'], aged['caseCounts']['open'])
        self.assertEqual(exit_round['evidenceTransitions']['resolved'], 0)
        self.assertEqual(reentry['evidenceTransitions']['reentered'], reentry['caseCounts']['open'])
        self.assertTrue(all(row['observedSince'] == '2027-12-17' and row['preparedRounds'] == 1
                            for row in progress['unresolved']['cases']))
        self.assertEqual([row['caseId'] for row in progress['unresolved']['cases']],
                         sorted(row['caseId'] for row in progress['unresolved']['cases']))
        after_decisions = json.loads(self.replay_chain_cli('--case-progress', *flags[:3 * 3]))['unresolved']['cases']
        self.assertTrue(all(row['observedDays'] == 0 and row['preparedRounds'] == 1 for row in after_decisions))
        through_refresh = json.loads(self.replay_chain_cli('--case-progress', *flags[:5 * 3]))['unresolved']['cases']
        reopened = next(row for row in through_refresh if row['caseId'] == audience['caseId'])
        self.assertEqual((reopened['observedDays'], reopened['preparedRounds'], reopened['state']), (0, 1, 'open'))
        self.assertEqual((through_refresh[0]['observedDays'], through_refresh[0]['preparedRounds']), (3, 3))

        mode = ('--case-history', audience['caseId'])
        history_raw = self.replay_chain_cli(*mode, *flags)
        self.assertEqual(history_raw, self.replay_chain_cli(*mode, *manifest_flags))
        history = json.loads(history_raw)
        self.assertEqual(set(history), {'format', 'schemaVersion', 'caseId', 'seedAuditSha256', 'rounds'})
        self.assertEqual(history['format'], 'TokenForgeCatalogReviewChainCaseHistory')
        self.assertEqual(history['schemaVersion'], 1)
        self.assertEqual(history['caseId'], audience['caseId'])
        self.assertEqual(history['seedAuditSha256'], digest(self.baseline))
        rows = history['rounds']
        self.assertEqual([row['state'] for row in rows],
                         ['open', 'acknowledged', 'acknowledged', 'acknowledged', 'open',
                          'open', 'outsideCurrentCohort', 'open'])
        self.assertEqual([row['evidenceChanged'] for row in rows if row['kind'] == 'prepared'],
                         [False, False, True, False, False, True])
        self.assertEqual([row['reopened'] for row in rows if row['kind'] == 'prepared'],
                         [False, False, True, False, False, True])
        self.assertEqual([(row['asOf'], row['decidedOn'], row['targeted'], row['reaffirmed'])
                          for row in rows if row['kind'] == 'decision'],
                         [('2026-12-12', '2026-12-12', True, False), ('2026-12-12', '2026-12-13', True, True)])
        for row, summary in zip(rows, progress['rounds'], strict=True):
            keys = {'bundleSha256', 'catalogCommit', 'auditSha256', 'casesSha256', 'decisionSha256',
                    'planSha256', 'asOf', 'kind'}
            self.assertEqual({key: row[key] for key in keys}, {key: summary[key] for key in keys})
            self.assertEqual(set(row), keys | {'present', 'state', 'evidenceSha256'} |
                             ({'decidedOn', 'targeted', 'reaffirmed'} if row['kind'] == 'decision'
                              else {'evidenceChanged', 'reopened'}))
            self.assertTrue(row['present'])
        self.assertEqual(rows[0]['evidenceSha256'], audience['evidenceSha256'])

        other = next(row for row in json.loads((first[0] / 'cases.json').read_bytes())
                     if row['caseId'] != audience['caseId'])
        other_history = json.loads(self.replay_chain_cli('--case-history', other['caseId'], *flags))
        other_rows = other_history['rounds']
        self.assertNotIn(other['caseId'].encode(), history_raw)
        self.assertEqual((other_rows[1]['state'], other_rows[1]['targeted'], other_rows[1]['reaffirmed']),
                         ('open', False, False))
        self.assertEqual(other_rows[4]['state'], 'cleared')
        self.assertEqual(other_rows[4]['evidenceSha256'], other_rows[3]['evidenceSha256'])

        missing = ('--case-history', 'ffffffff-ffff-ffff-ffff-ffffffffffff/SignInAudience')
        missing_history = json.loads(self.replay_chain_cli(*missing, *flags))
        misses = missing_history['rounds']
        self.assertEqual(len(misses), len(rounds))
        self.assertTrue(all(not row['present'] and row['state'] is None and row['evidenceSha256'] is None
                            for row in misses))
        batch = (*mode, *missing, '--case-history', other['caseId'], *mode)
        expected = [history, missing_history, other_history, history]
        self.assertEqual(json.loads(self.replay_chain_cli(*batch, *flags)), expected)
        self.assertEqual(json.loads(self.replay_chain_cli(*mode * 25, *flags)), [history] * 25)
        self.replay_chain_cli(*mode * 26, *flags, status=2, error=b'1 to 25')
        self.replay_chain_cli(*batch, *flags[:-1], '0' * 64, status=1)

        with patch.object(sys, 'path', [str(SCRIPT.parent), *sys.path]):
            module = runpy.run_path(str(SCRIPT))
        replay = module['replay_chain']
        runner = replay.__globals__
        self.assertEqual(module['encoded'](replay(self.repo, rounds, case_history=mode[1])), history_raw)
        verify = Mock(wraps=runner['_verify_bundle'])
        with patch.dict(runner, _verify_bundle=verify):
            self.assertEqual(replay(self.repo, rounds, case_history=batch[1::2]), expected)
        self.assertEqual([call.args[:2] for call in verify.call_args_list], rounds)

        for invalid in ('', audience['caseId'].upper(), f'{APP}/Unknown', '0' * 36 + '/SignInAudience',
                        '00000000-0000-0000-0000-000000000000/SignInAudience'):
            self.replay_chain_cli('--case-history', invalid, *flags, status=2, error=b'canonical')
            self.replay_chain_cli(*mode, '--case-history', invalid, *flags, status=2, error=b'canonical')
        for combination in (('--case-progress',), ('--review-metrics',), ('--metadata-app', APP),
                            ('--metadata-field', 'SignInAudience')):
            self.replay_chain_cli(*batch, *combination, *flags, status=2)
        self.replay_chain_cli(*mode, *flags, '--output', self.repo / 'report', command='report-chain', status=2)
        self.replay_chain_cli(*mode, *flags[:-1], '0' * 64, status=1)
        self.replay_chain_cli(*missing, *flags[:-1], '0' * 64, status=1)

        path = returned[0] / 'cases.json'
        path.write_bytes(path.read_bytes() + b'\n')
        self.replay_chain_cli('--case-progress', *flags, status=1, error=b'files differ')
        self.replay_chain_cli(*batch, *flags, status=1, error=b'files differ')

    def test_review_metrics_over_verified_chain(self):
        scope = FIXTURE['FIXTURE']
        leaving = scope['UNKNOWN']
        catalog = json.loads((self.repo / 'applications.json').read_bytes())
        catalog['Applications'][leaving] = {}
        claims = catalog['Applications'][APP]['Records']['Discovery///']['Attributes']['SourceClaims']
        claims.append({'Location': 'https://example.org/other-source', 'Evidence': 'PublishedFixture',
                       'RedirectUris': ['https://example.org/other-callback']})
        self.write('applications.json', catalog)
        self.write_evidence(APP, RESOURCE, leaving)
        evidence_path = self.repo / 'applications.verified-evidence.json'
        evidence = json.loads(evidence_path.read_bytes())
        evidence['Applications'][APP]['SignInAudience'] = 'AzureADMyOrg'
        self.write(evidence_path.name, evidence)
        row, chunk = scope['observation'], scope['chunk']
        self.write(scope['FIRST'], chunk(row(), row(leaving)))
        self.commit()

        def reviewed_config(plan_path, field, value, day, *, date_kind='publication'):
            capture = self.repo / 'publication.json'
            self.write(capture.name, {'appId': APP})
            config = self.repo / 'reviewed-config.json'
            self.write(config.name, {
                'format': 'TokenForgeReviewedConfigurationEvidence', 'schemaVersion': 1,
                'catalogCommit': self.pin,
                'sources': [{'file': capture.name, 'sha256': digest(capture), 'kind': 'publicDocumentation',
                             'url': 'https://example.org/private-publication-fixture',
                             'evidenceDate': day} | ({'evidenceDateKind': date_kind} if date_kind else {})],
                'claims': [{'appId': APP, 'field': field, 'value': value,
                            'sourceSha256': digest(capture), 'locator': 'private-locator-fixture'}],
            })
            plan = json.loads(plan_path.read_bytes())
            plan['inputs']['reviewedConfiguration'] = {'file': config.name, 'sha256': digest(config)}
            self.write(plan_path.name, plan)
            return plan_path

        plan = self.plan(self.readback('2025-12-12', 'AzureADMultipleOrgs'),
                         self.readback('2026-12-10', identifier_uris=['api://private-fixture']),
                         self.readback('2026-12-20', identifier_uris=['api://private-fixture']),
                         self.readback('2026-12-12', 'AzureADMyOrg') | {'appId': leaving},
                         self.readback('2026-12-12', 'AzureADMultipleOrgs') | {'appId': leaving})
        first = self.prepare('first-metrics', reviewed_config(plan, 'SignInAudience', 'AzureADMultipleOrgs', '2026-12-19'))

        claim, _ = claims
        claim['Name'] = 'Replacement private fixture'
        for source_claim in claims:
            del source_claim['RedirectUris']
        self.write('applications.json', catalog)
        self.write_evidence(APP, RESOURCE, leaving)
        self.write(scope['FIRST'], chunk(row(), row(RESOURCE, APP)))
        self.write(scope['SECOND'], chunk(row(RESOURCE, APP, ObservedAt='2026-10-13T00:00:00Z')))
        self.commit()
        plan = self.plan(self.readback('2026-12-12', 'AzureADMultipleOrgs'), as_of='2026-12-13')
        second = self.prepare('second-metrics', reviewed_config(plan, 'PublicClient', True, '2026-12-10'), first)

        decision = self.decision(second[1]['bundleSha256'], self.case(second[0], 'PublicClient'))
        document = json.loads(decision.read_bytes())
        reaffirm = self.case(second[0], 'RedirectUris')
        document['decidedOn'] = '2026-12-14'
        document['decisions'].append({'caseId': reaffirm['caseId'], 'evidenceSha256': reaffirm['evidenceSha256'],
                                      'state': 'open', 'reason': 'Private reaffirmation fixture'})
        self.write(decision.name, document)
        reviewed = self.review(second, 'reviewed-metrics', decision)
        plan = self.plan(as_of='2026-12-14')
        third = self.prepare('third-metrics',
                             reviewed_config(plan, 'Ownership', 'Legacy fixture', '2026-12-09', date_kind=None),
                             reviewed)

        rounds = [(root, receipt['bundleSha256']) for root, receipt in (first, second, reviewed, third)]
        flags = [arg for root, pin in rounds for arg in ('--round', root, pin)]
        manifest = self.write_chain_manifest('metrics.json', *((root.name, pin) for root, pin in rounds))
        mode = '--review-metrics'
        raw = self.replay_chain_cli(mode, *flags)
        self.assertEqual(raw, self.replay_chain_cli(
            mode, '--chain-manifest', manifest, '--chain-manifest-sha256', digest(manifest)))
        report = json.loads(raw)
        self.assertEqual(report['format'], 'TokenForgeCatalogReviewChainMetrics')
        start, updated, review, final = report['rounds']
        self.assertEqual(start['baselineAuditSha256'], report['seedAuditSha256'])
        self.assertEqual(updated['baselineAuditSha256'], start['auditSha256'])
        self.assertEqual(updated['comparisonCohort'], {'shared': 1, 'entered': 1, 'left': 1})
        for entry, (root, pin) in zip(report['rounds'], rounds, strict=True):
            self.assertEqual(entry['bundleSha256'], pin)
            self.assertEqual(entry['planSha256'], digest(root / 'plan.json'))
        for entry in (start, updated, final):
            self.assertEqual((entry['auditedApps'], entry['staleAfterDays']), (2, 365))
            for field in entry['fields'].values():
                for key in ('statusCounts', 'latestObservationAge', 'latestPublicationAge'):
                    self.assertEqual(sum(field[key].values()), 2)
        initial, changed = start['fields'], updated['fields']
        self.assertEqual(initial['SignInAudience']['statusCounts'], {'observed': 0, 'unknown': 0, 'conflicting': 2})
        self.assertEqual(initial['SignInAudience']['latestObservationAge']['stale'], 1)
        self.assertEqual(initial['SignInAudience']['latestObservationAge']['withinThreshold'], 1)
        self.assertEqual(initial['SignInAudience']['latestPublicationAge']['future'], 1)
        self.assertEqual(initial['IdentifierUris']['latestObservationAge']['future'], 1)
        self.assertEqual(initial['IdentifierUris']['latestObservationAge']['withinThreshold'], 0)
        self.assertEqual(initial['IdentifierUris']['latestObservationAge']['noEvidence'], 1)
        self.assertEqual(initial['Name']['latestObservationAge']['undatedEvidence'], 1)
        self.assertEqual(initial['IdentifierUris']['sharedClientTransitions']['newlyDocumented'], 1)
        self.assertEqual(changed['SignInAudience']['sharedClientTransitions']['resolvedConflict'], 1)
        self.assertEqual(changed['SignInAudience']['sharedClientTransitions']['conflictEvidenceLost'], 0)
        self.assertEqual(changed['Name']['sharedClientTransitions']['valuesChanged'], 1)
        self.assertEqual(changed['RedirectUris']['sharedClientTransitions']['lostEvidence'], 1)
        self.assertEqual(changed['RedirectUris']['sharedClientTransitions']['conflictEvidenceLost'], 1)
        self.assertEqual(changed['RedirectUris']['sharedClientTransitions']['resolvedConflict'], 0)
        self.assertEqual(changed['PublicClient']['sharedClientTransitions']['enteredConflict'], 1)
        self.assertEqual(changed['PublicClient']['latestObservationAge']['publicationOnly'], 1)
        self.assertEqual(changed['PublicClient']['latestPublicationAge']['withinThreshold'], 1)
        self.assertEqual((review['kind'], review['asOf'], review['decidedOn']),
                         ('decision', '2026-12-13', '2026-12-14'))
        self.assertEqual(review['auditSha256'], updated['auditSha256'])
        self.assertEqual(review['reviewerActions'], 2)
        self.assertEqual(review['reaffirmed'], 1)
        self.assertEqual(review['reviewerStateTransitions'], {'open': {'acknowledged': 1}})
        self.assertFalse(review.keys() & {'fields', 'auditedApps', 'comparisonCohort', 'staleAfterDays'})
        self.assertEqual((final['kind'], final['asOf']), ('prepared', '2026-12-14'))
        self.assertEqual(final['baselineAuditSha256'], updated['auditSha256'])
        self.assertEqual(final['comparisonCohort'], {'shared': 2, 'entered': 0, 'left': 0})
        ownership = final['fields']['Ownership']
        self.assertEqual(ownership['sharedClientTransitions']['newlyDocumented'], 1)
        self.assertEqual(ownership['latestObservationAge']['unclassifiedDate'], 1)
        self.assertEqual(ownership['latestObservationAge']['undatedEvidence'], 0)
        self.assertEqual(ownership['latestPublicationAge']['noPublicationDate'], 2)
        for private in (APP, RESOURCE, leaving, 'AzureAD', 'Replacement private fixture', 'https://',
                        'private-locator-fixture', 'Private reaffirmation fixture', str(self.repo),
                        'Legacy fixture', '2025-12-12', '2026-12-09', '2026-12-19', '2026-12-20'):
            self.assertNotIn(private.encode(), raw)

        self.replay_chain_cli(mode, *flags[:-1], '0' * 64, status=1, error=b'digest does not match')
        for bad in (('--case-progress',), ('--metadata-app', APP), ('--metadata-field', 'Name')):
            with self.subTest(bad=bad):
                self.replay_chain_cli(mode, *bad, *flags, status=2, local_repo=False)

    def test_exact_metadata_history_over_verified_chain(self):
        path = self.plan(self.readback('2026-12-10', 'AzureADMultipleOrgs'))
        plan = json.loads(path.read_bytes())
        capture = self.repo / 'publication.json'
        self.write(capture.name, {'appId': APP})
        config = self.repo / 'reviewed-config.json'
        self.write(config.name, {
            'format': 'TokenForgeReviewedConfigurationEvidence', 'schemaVersion': 1,
            'catalogCommit': self.pin,
            'sources': [{'file': capture.name, 'sha256': digest(capture), 'kind': 'publicDocumentation',
                         'url': 'https://example.org/private-publication-fixture',
                         'evidenceDate': '2026-12-11', 'evidenceDateKind': 'publication'}],
            'claims': [{'appId': APP, 'field': 'SignInAudience', 'value': 'AzureADMyOrg',
                        'sourceSha256': digest(capture), 'locator': 'private-locator-fixture'}],
        })
        plan['inputs']['reviewedConfiguration'] = {'file': config.name, 'sha256': digest(config)}
        self.write(path.name, plan)
        first = self.prepare('first-history', path)
        decision = self.decision(first[1]['bundleSha256'], self.case(first[0], 'SignInAudience'))
        document = json.loads(decision.read_bytes())
        self.write(decision.name, document | {'decidedOn': '2026-12-13'})
        reviewed = self.review(first, 'reviewed-history', decision)

        catalog = json.loads((self.repo / 'applications.json').read_bytes())
        claim, = catalog['Applications'][APP]['Records']['Discovery///']['Attributes']['SourceClaims']
        claim['Name'] = 'Replacement private fixture'
        self.write('applications.json', catalog)
        self.commit()
        changed = self.prepare('changed-history', self.plan(as_of='2026-12-14'), reviewed)
        claim['Location'] = 'https://example.org/new-location'
        self.write('applications.json', catalog)
        self.commit()
        updated = self.prepare('updated-history', self.plan(as_of='2026-12-15'), changed)

        scopes = {path: path.read_bytes() for path in (self.repo / 'scopes').glob('*.json')}
        for path, raw in scopes.items():
            export = json.loads(raw)
            export['Observations'] = [row for row in export['Observations'] if row['ClientId'] != APP]
            self.write(path, export)
        self.commit()
        published = self.prepare('published-history', self.plan(as_of='2026-12-16'), updated)

        missing = json.loads(json.dumps(catalog))
        del missing['Applications'][APP]
        self.write('applications.json', missing)
        self.write_evidence(RESOURCE)
        self.commit()
        absent = self.prepare('absent-history', self.plan(as_of='2026-12-17'), published)
        self.write('applications.json', catalog)
        self.write_evidence(APP, RESOURCE)
        for path, raw in scopes.items():
            path.write_bytes(raw)
        self.commit()
        returned = self.prepare('returned-history', self.plan(as_of='2026-12-18'), absent)

        rounds = [(root, receipt['bundleSha256']) for root, receipt in
                  (first, reviewed, changed, updated, published, absent, returned)]
        flags = [arg for root, pin in rounds for arg in ('--round', root, pin)]
        manifest = self.write_chain_manifest('history.json', *((root.name, pin) for root, pin in rounds))
        locator = ('--chain-manifest', manifest, '--chain-manifest-sha256', digest(manifest))
        mode = ('--metadata-app', APP)
        report = self.replay_chain_cli(*mode, *flags)
        self.assertEqual(report, self.replay_chain_cli(*mode, *locator))
        history = json.loads(report)
        self.assertEqual(history['format'], 'TokenForgeCatalogReviewChainMetadataHistory')
        self.assertEqual(history['appId'], APP)
        start, review, replacement, claim_update, fallback, left, reentry = history['rounds']
        self.assertEqual(len(start['metadataFields']), 6)
        self.assertEqual(start['metadataFields']['SignInAudience'], {
            'status': 'conflicting', 'latestObservationDate': '2026-12-10', 'latestPublicationDate': '2026-12-11'})
        self.assertEqual(start['reviewerStates']['SignInAudience'], 'open')
        self.assertEqual(review['reviewerStates']['SignInAudience'], 'acknowledged')
        self.assertEqual((review['kind'], review['asOf'], review['decidedOn']), ('decision', '2026-12-12', '2026-12-13'))
        for key in ('metadataFields', 'metadataBasis', 'evidenceBundleSha256'):
            self.assertEqual(start[key], review[key])
        self.assertIsNone(review['evidenceTransitions'])
        self.assertEqual(replacement['evidenceTransitions']['previousPreparedBundleSha256'], rounds[0][1])
        self.assertEqual(replacement['evidenceTransitions']['fields']['Name'], 'valuesChanged')
        self.assertEqual(start['metadataFields']['Name']['status'], 'observed')
        self.assertEqual(replacement['metadataFields']['Name']['status'], 'observed')
        self.assertEqual(claim_update['evidenceTransitions']['fields']['Name'], 'claimSetOnly')
        self.assertEqual((fallback['cohort'], fallback['metadataBasis']), ('verified', 'publishedCatalog'))
        self.assertTrue(fallback['evidenceTransitions']['basisChanged'])
        self.assertEqual(fallback['evidenceTransitions']['cohort'], 'unchanged')
        self.assertEqual(fallback['evidenceTransitions']['fields']['SignInAudience'], 'becameUnknown')
        self.assertEqual((left['cohort'], left['metadataBasis'], left['metadataFields']), ('absent', None, {}))
        self.assertEqual(left['reviewerStates']['SignInAudience'], 'outsideCurrentCohort')
        self.assertEqual(left['evidenceTransitions']['cohort'], 'left')
        self.assertEqual(reentry['evidenceTransitions']['cohort'], 'entered')
        self.assertEqual(reentry['metadataBasis'], 'reviewAudit')

        field = (*mode, '--metadata-field', 'Name')
        focused = self.replay_chain_cli(*field, *flags)
        self.assertEqual(focused, self.replay_chain_cli(*field, *locator))
        for full, selected in zip(history['rounds'], json.loads(focused)['rounds'], strict=True):
            for key in ('metadataFields', 'reviewerStates'):
                self.assertEqual(selected[key], {k: v for k, v in full[key].items() if k == 'Name'})
        for app, cohort, basis in ((RESOURCE, 'verified', 'publishedCatalog'),
                                   (FIXTURE['EXCLUDED'], 'absent', None),
                                   ('99999999-9999-9999-9999-999999999999', 'absent', None)):
            control = json.loads(self.replay_chain_cli('--metadata-app', app, *flags))['rounds']
            self.assertTrue(all((row['cohort'], row['metadataBasis']) == (cohort, basis) for row in control))
            self.assertTrue(all(not row['reviewerStates'] for row in control))
        for private in (b'AzureAD', b'Replacement private fixture', b'https://', b'private-locator-fixture',
                        b'Preserve both sources', os.fsencode(self.repo)):
            self.assertNotIn(private, report)
        self.replay_chain_cli(*field, *flags[:-1], '0' * 64, status=1, error=b'digest does not match')
        for bad in (('--metadata-field', 'Name'), (*mode, '--case-progress'),
                    ('--case-progress', '--metadata-field', 'Name'),
                    ('--metadata-app', 'bad'), (*mode, '--metadata-field', 'bad')):
            with self.subTest(bad=bad):
                self.replay_chain_cli(*bad, *flags, status=2)

    def test_replay_rebuilds_from_configuration_inputs_and_checks_the_plan(self):
        first, first_receipt = self.prepare('initial-configuration', self.plan())
        plan_path = self.plan(self.readback('2026-12-10', 'AzureADMyOrg'))
        plan = json.loads(plan_path.read_bytes())
        _, config_path, _, config_pin = FIXTURE['ObservedClientAuditTests'].configuration(self)
        plan['inputs']['reviewedConfiguration'] = {'file': config_path.name, 'sha256': config_pin}
        self.write(plan_path.name, plan)
        bundle, receipt = self.prepare('with-retained-configuration', plan_path, (first, first_receipt))
        args = ('--bundle', bundle)
        replay_args = ('replay', '--catalog-repo', self.repo, *args, '--bundle-sha256')
        initial = self.run_command(*replay_args, receipt['bundleSha256'])
        self.assertEqual(initial['format'], 'TokenForgeCatalogAuditReplay')
        self.assertEqual(initial['retainedInputCount'], 3)
        self.assertEqual(initial['auditSha256'], digest(bundle / 'audit.json'))
        self.assertEqual(initial, self.run_command(*replay_args, receipt['bundleSha256']))

        capture = bundle / 'inputs' / plan['inputs']['approvedConfigurationReadback']['file']
        replacement = json.loads(capture.read_bytes())
        replacement['records'][0]['signInAudience'] = 'AzureADandPersonalMicrosoftAccount'
        capture.write_text(json.dumps(replacement))
        replacement_pin = digest(capture)
        plan['inputs']['approvedConfigurationReadback']['sha256'] = replacement_pin
        (bundle / 'plan.json').write_text(json.dumps(plan))
        outer = bundle / 'BUNDLE.json'
        edited = json.loads(outer.read_bytes())
        edited['files'][str(capture.relative_to(bundle))] = replacement_pin
        edited['files']['plan.json'] = digest(bundle / 'plan.json')
        outer.write_text(json.dumps(edited))
        edited_pin = digest(outer)
        self.run_command('verify', *args, '--bundle-sha256', edited_pin)
        rejected = subprocess.run([sys.executable, '-B', SCRIPT, *replay_args, edited_pin],
                                  capture_output=True, timeout=20)
        self.assertEqual(rejected.returncode, 1)
        self.assertIn(b'audit does not reproduce', rejected.stderr)
        self.assertFalse(rejected.stdout)
        self.replay_chain_cli('--round', first, first_receipt['bundleSha256'], '--round', bundle, edited_pin,
                              status=1, error=b'audit does not reproduce')

    def test_audience_candidate_import_uses_verified_private_copy(self):
        tool = SCRIPT.with_name('Stage-TokenForgeCatalogAudienceReview.py')
        with patch.object(sys, 'path', [str(SCRIPT.parent), *sys.path]):
            module = runpy.run_path(str(tool))
        rounds = module['rounds']
        root = self.repo / 'candidate'
        root.mkdir()
        bundle = root / 'candidate.bundle'
        original = b'original synthetic marker'
        bundle.write_bytes(original)
        repository = self.repo / 'scratch.git'
        repository.mkdir(mode=0o700)
        outer = {'candidateCommit': self.pin, 'files': {'candidate.bundle': digest(bundle)}}
        replacement = root / 'replacement'
        replacement.write_bytes(b'replacement synthetic marker')
        copy_evidence = rounds.copy_evidence

        def copy_then_replace(source, target, limit, expected):
            size = copy_evidence(source, target, limit, expected)
            self.assertEqual(limit, rounds.MAX_FILE)
            replacement.replace(bundle)
            return size

        def read_bundle(command, action, path):
            self.assertEqual((command, action), ('bundle', 'unbundle'))
            staged = Path(path)
            self.assertEqual(staged.parent.parent, repository)
            self.assertEqual(staged.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(staged.stat().st_mode & 0o777, 0o600)
            self.assertEqual(staged.read_bytes(), original)
            self.assertEqual(bundle.read_bytes(), b'replacement synthetic marker')
            return b''

        git = Mock()
        git._read.side_effect = read_bundle
        with patch.object(rounds, 'copy_evidence', side_effect=copy_then_replace):
            with self.assertRaisesRegex(module['ERROR'], 'exactly the private candidate reference'):
                module['import_candidate'](root, outer, git, repository)
        git._read.assert_called_once()
        self.assertEqual(list(repository.iterdir()), [])

        git.reset_mock()
        with self.assertRaisesRegex(module['ERROR'], 'does not match its independent pin'):
            module['import_candidate'](root, outer, git, repository)
        git._read.assert_not_called()
        self.assertEqual(list(repository.iterdir()), [])

    def test_stage_private_audience_and_verify_exact_parent(self):
        old = self.readback('2025-12-01', 'AzureADMyOrg')
        current = self.readback('2026-12-10', 'AzureADMultipleOrgs')
        bundle, summary = self.prepare('round', self.plan(old, current))
        pin = summary['bundleSha256']
        case_args = ('--bundle', bundle, '--bundle-sha256', pin)
        page = self.run_command('cases', *case_args, '--actionable')
        self.assertEqual(page['count'], 1)
        row = page['cases'][0]
        case = self.case(bundle, 'SignInAudience')
        self.assertEqual(row['caseId'], case['caseId'])
        selected, = row['eligibleClaimSha256']
        approval = {'format': 'TokenForgePrivateAudienceAcceptance', 'schemaVersion': 1,
                    'reviewBundleSha256': pin, 'acceptedOn': '2026-12-12',
                    'decisions': [{'caseId': row['caseId'], 'caseEvidenceSha256': row['evidenceSha256'],
                                   'claimSha256': selected, 'reason': 'Prefer the latest dated observation.'}]}
        acceptance = self.repo / 'acceptance.json'
        candidate = self.repo / 'candidate'
        tool = FILES / 'scripts/Stage-TokenForgeCatalogAudienceReview.py'

        def stage(command, *options, ok=True):
            run = subprocess.run([sys.executable, '-B', tool, command, '--catalog-repo', self.repo,
                                  '--review-bundle', bundle, '--review-bundle-sha256', pin, *options],
                                 capture_output=True, timeout=25)
            self.assertEqual(run.returncode, 0 if ok else 1, run.stderr.decode())
            if ok:
                return json.loads(run.stdout)
            self.assertFalse(run.stdout)

        def stage_approval(output, ok=True):
            self.write(acceptance.name, approval)
            return stage('stage', '--acceptance', acceptance, '--acceptance-sha256',
                         digest(acceptance), '--output', output, ok=ok)

        refs = subprocess.check_output(['git', '-C', self.repo, 'show-ref'])
        receipt = stage_approval(candidate)
        self.assertEqual(receipt, stage('verify', '--candidate', candidate,
                                        '--candidate-sha256', receipt['candidateBundleSha256']))
        self.assertEqual(receipt['parentCommit'], self.pin)
        self.assertEqual(receipt['changedApps'], 1)
        self.assertEqual(receipt['rollback']['trustedManifestSha256'], digest(bundle / 'trusted-v3.json'))
        for name in ('applications.json', 'applications.non-verified.json'):
            self.assertEqual((candidate / 'snapshot' / name).read_bytes(), (bundle / 'snapshot' / name).read_bytes())
        audit = json.loads((candidate / 'audit.json').read_bytes())
        entry = next(client for client in audit['clients'] if client['AppId'] == APP)
        self.assertEqual(entry['catalogVerification']['SignInAudience'], current['signInAudience'])
        audience = entry['after']['SignInAudience']
        self.assertEqual(audience['reviewedValue']['value'], current['signInAudience'])
        self.assertEqual(audience['claims'], case['metadata']['claims'])
        self.assertEqual(audience['status'], 'conflicting')
        self.assertEqual(refs, subprocess.check_output(['git', '-C', self.repo, 'show-ref']))

        approval['decisions'][0]['claimSha256'] = '0' * 64
        rejected = self.repo / 'rejected'
        stage_approval(rejected, ok=False)
        self.assertFalse(rejected.exists())
        (candidate / 'rollback.json').write_text('{}')
        stage('verify', '--candidate', candidate, '--candidate-sha256',
              receipt['candidateBundleSha256'], ok=False)

    def test_actionable_skips_disagreeing_latest_observations(self):
        rows = [self.readback('2026-12-10', 'AzureADMyOrg'),
                self.readback('2026-12-10', 'AzureADMultipleOrgs')]
        bundle, receipt = self.prepare('round', self.plan(*rows))
        args = ('--bundle', bundle, '--bundle-sha256', receipt['bundleSha256'], '--reason', 'conflict')
        self.assertGreater(self.run_command('cases', *args)['count'], 0)
        self.assertEqual(self.run_command('cases', *args, '--actionable')['count'], 0)

    def test_combines_overlapping_same_tenant_grant_captures(self):
        self.make_native_snapshot()
        first = self.prepare('before-grants', self.plan())
        shared = {'Activity': 'Remove delegated permission grant', 'ObservedAt': '2026-12-11T03:00:00Z',
                  'Result': 'success', 'ClientAppId': APP, 'ResourceAppId': RESOURCE,
                  'GrantId': 'synthetic-private-grant-id', 'ScopesBefore': ['Removed.Read'], 'ScopesAfter': []}
        added = dict(shared, Activity='Add delegated permission grant', ObservedAt='2026-12-10T03:00:00Z',
                     ScopesBefore=['Example.Read'], ScopesAfter=['Example.Read', 'Removed.Read', 'example.Read'])
        later = dict(shared, ObservedAt='2026-12-12T03:00:00Z', ClientAppId=RESOURCE, ScopesBefore=None)
        for filename, events in [('earlier.json', [shared, added]), ('later.json', [shared, later])]:
            self.write(filename, {'Format': 'TokenForgeGrantConsentAuditInput', 'SchemaVersion': 2, 'Events': events})
        captures = [{'file': name, 'sha256': digest(self.repo / name)} for name in ('earlier.json', 'later.json')]
        plan_path = self.plan()
        plan = json.loads(plan_path.read_bytes())
        plan['inputs']['approvedGrantAudits'] = {'sameTenant': True, 'captures': captures}
        self.write(plan_path.name, plan)
        bundle, receipt = self.prepare('combined-grants', plan_path, first)
        raw = (bundle / 'audit.json').read_bytes()
        self.assertNotIn(b'synthetic-private-grant-id', raw)
        audit = json.loads(raw)
        pair, = audit['pairs']
        observations = pair['tenantConsentEvidence']['observations']
        addition, observation = observations
        self.assertEqual(addition['AddedScopes'], ['Removed.Read', 'example.Read'])
        self.assertEqual(observation['RemovedScopes'], ['Removed.Read'])
        self.assertEqual([source['sha256'] for source in observation['sources']],
                         sorted(row['sha256'] for row in captures))

        report = FILES / 'scripts/Report-TokenForgeCatalogRefresh.py'
        args = (sys.executable, '-B', report, '--catalog-repo', self.repo, '--baseline', first[0],
                '--baseline-sha256', first[1]['bundleSha256'], '--review-bundle', bundle,
                '--review-bundle-sha256', receipt['bundleSha256'])
        full = json.loads(subprocess.check_output(args, timeout=20))
        self.assertEqual(full['current']['coverage']['bySource']['directoryGrantEvent']['records'], 3)
        attributed = json.loads(subprocess.check_output([*args, '--sources'], timeout=20))
        sources = [row for row in attributed['sources'] if row['category'] == 'directoryGrantEvent']
        self.assertEqual(len(sources), 2)
        self.assertEqual(attributed['categoryTotals']['directoryGrantEvent']['pairsWithEvidence']['current'], 2)
        self.assertEqual(sorted(source['units']['namedPairScopes']['onlyCurrentSource'] for source in sources), [0, 2])
        timeline = json.loads(subprocess.check_output(
            [*args, '--timeline', '--app-id', APP, '--resource-id', RESOURCE], timeout=20))
        earlier, newer, grant, removal = timeline['events']
        self.assertEqual([earlier['kind'], newer['kind'], grant['kind'], removal['kind']],
                         ['tokenObservation', 'tokenObservation', 'directoryGrantEvent', 'directoryGrantEvent'])
        self.assertEqual(set(earlier['rounds']), {'baseline', 'current'})
        self.assertEqual(set(removal['rounds']), {'current'})
        self.assertEqual(grant['evidence']['AddedScopes'], ['Removed.Read', 'example.Read'])
        self.assertEqual(removal['evidence']['RemovedScopes'], ['Removed.Read'])
        self.assertEqual(removal['rounds']['current'], observation['sources'])
        self.assertEqual(timeline['baseline']['grantCaptureCount'], 0)
        self.assertEqual(timeline['current']['grantCaptureCount'], 2)
        compared_args = [*args, '--scope-evidence', '--app-id', APP, '--resource-id', RESOURCE]
        raw_comparison = subprocess.check_output(compared_args, timeout=20)
        self.assertEqual(raw_comparison, subprocess.check_output(compared_args, timeout=20))
        compared = json.loads(raw_comparison)
        self.assertEqual(compared['events'], timeline['events'])
        declared, = compared['declarations']
        self.assertEqual(declared['scopes'], ['Declared.Read'])
        self.assertEqual(declared['rounds'], {name: digest(bundle / 'snapshot/applications.json')
                                             for name in ('baseline', 'current')})
        by_scope = {row['scope']: row for row in compared['scopes']}
        self.assertEqual(by_scope['Declared.Read']['declarationRows'], [0])
        self.assertEqual(by_scope['Declared.Read']['tokenEvents'], [])
        self.assertEqual(by_scope['Example.Read']['tokenEvents'], [0, 1])
        self.assertEqual(by_scope['Example.Read']['signatureValidatedTokenEvents'], [1])
        self.assertEqual(by_scope['Example.Read']['grantBeforeEvents'], [2])
        self.assertEqual(by_scope['Example.Read']['grantAfterEvents'], [2])
        self.assertEqual(by_scope['example.Read']['tokenEvents'], [])
        self.assertEqual(by_scope['example.Read']['grantAddedEvents'], [2])
        self.assertEqual(by_scope['Removed.Read']['grantRemovedEvents'], [3])
        gap_args = [*args, '--scope-gaps']
        raw_gaps = subprocess.check_output(gap_args, timeout=20)
        self.assertEqual(raw_gaps, subprocess.check_output(gap_args, timeout=20))
        gaps = json.loads(raw_gaps)
        self.assertEqual(gaps['current']['pairsWithoutNamedScopes'], 1)
        self.assertFalse(gaps['baseline']['directoryGrantInputSupplied'])
        self.assertTrue(gaps['current']['directoryGrantInputSupplied'])
        by_source_combination = {tuple(row['sources']): row['count']
                                 for row in gaps['current']['pairScopeCountsBySourceCombination']}
        self.assertEqual(by_source_combination, {
            ('tokenObservation', 'directoryGrantEvent'): 1, ('tokenObservation',): 1,
            ('directoryGrantEvent',): 2, ('publishedPermissionClaim',): 2,
        })
        first_gap, second_gap = gaps['reviewQueue']
        self.assertEqual((first_gap['appId'], first_gap['resourceId']), (APP, RESOURCE))
        self.assertEqual(first_gap['singleSourceScopeCount'], 4)
        self.assertEqual(first_gap['newSingleSourceScopeCount'], 2)
        self.assertEqual(first_gap['singleSourceScopes'], {
            'tokenObservation': ['openid'], 'publishedPermissionClaim': ['Declared.Read'],
            'directoryGrantEvent': ['Removed.Read', 'example.Read'],
        })
        self.assertEqual((second_gap['appId'], second_gap['resourceId']), (RESOURCE, APP))
        selected = json.loads(subprocess.check_output(
            [*gap_args, '--scope-gap-source', 'tokenObservation', '--scope-gap-limit', '1'], timeout=20))
        self.assertEqual(selected['current'], gaps['current'])
        self.assertEqual(selected['queueSelection'], {
            'source': 'tokenObservation', 'totalPairs': 2, 'matchingPairs': 1, 'limit': 1,
        })
        self.assertEqual(selected['reviewQueue'], [first_gap])
        self.assertEqual(gaps['scopeSupportChanges'], [
            {'before': [], 'current': ['directoryGrantEvent'], 'count': 2},
            {'before': ['tokenObservation'], 'current': ['tokenObservation', 'directoryGrantEvent'], 'count': 1},
        ])
        queue_path = self.repo / 'scope-gaps.json'
        queue_path.write_bytes(raw_gaps)
        queue_args = [*args, '--scope-evidence', '--pair-queue', queue_path, digest(queue_path), '--queue-limit', '1']
        first_page = json.loads(subprocess.check_output(queue_args, timeout=20))
        self.assertEqual(first_page['results'], [compared])
        self.assertEqual(first_page['queue'], {
            'sha256': digest(queue_path), 'baselineBundleSha256': first[1]['bundleSha256'],
            'currentBundleSha256': receipt['bundleSha256'], 'source': None,
            'matchingPairs': 2, 'materializedPairs': 2, 'offset': 0, 'limit': 1, 'nextOffset': 1,
        })
        second_page = json.loads(subprocess.check_output([*queue_args, '--queue-offset', '1'], timeout=20))
        self.assertEqual([(row['appId'], row['resourceId']) for row in second_page['results']], [(RESOURCE, APP)])
        self.assertIsNone(second_page['queue']['nextOffset'])
        end_page = json.loads(subprocess.check_output([*queue_args, '--queue-offset', '2'], timeout=20))
        self.assertEqual(end_page['results'], [])
        self.assertIsNone(end_page['queue']['nextOffset'])
        filtered_path = self.repo / 'filtered-gaps.json'
        self.write(filtered_path.name, selected)
        filtered_page = json.loads(subprocess.check_output(
            [*args, '--scope-evidence', '--pair-queue', filtered_path, digest(filtered_path)], timeout=20))
        self.assertEqual(filtered_page['results'], [compared])
        self.assertEqual(filtered_page['queue']['source'], 'tokenObservation')
        for wrong in (dict(gaps, current={'bundleSha256': '0' * 64}),
                      dict(gaps, queueSelection=dict(gaps['queueSelection'], matchingPairs=0)),
                      dict(gaps, reviewQueue=[dict(first_gap, appId='invalid'), second_gap])):
            self.write(queue_path.name, wrong)
            result = subprocess.run([*args, '--scope-evidence', '--pair-queue', queue_path, digest(queue_path)],
                                    capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(result.stdout)
        result = subprocess.run(queue_args, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(result.stdout)
        grant_only = json.loads(subprocess.check_output(
            [*args, '--timeline', '--app-id', RESOURCE, '--resource-id', RESOURCE], timeout=20))
        event, = grant_only['events']
        self.assertEqual(event['kind'], 'directoryGrantEvent')
        self.assertIsNone(event['evidence']['ScopesBefore'])
        self.assertEqual(event['evidence']['ScopesAfter'], [])
        grant_only_comparison = json.loads(subprocess.check_output(
            [*args, '--scope-evidence', '--app-id', RESOURCE, '--resource-id', RESOURCE], timeout=20))
        self.assertEqual(grant_only_comparison['events'], grant_only['events'])
        self.assertEqual(grant_only_comparison['declarations'], [])
        self.assertEqual(grant_only_comparison['scopes'], [])
        unknown = FIXTURE['EXCLUDED']
        empty_comparison = json.loads(subprocess.check_output(
            [*args, '--scope-evidence', '--app-id', unknown, '--resource-id', RESOURCE], timeout=20))
        batch_args = [*args, '--scope-evidence', '--pair', RESOURCE, RESOURCE,
                      '--pair', APP.upper(), RESOURCE, '--pair', unknown, RESOURCE, '--pair', APP, RESOURCE]
        batch = json.loads(subprocess.check_output(batch_args, timeout=20))
        self.assertEqual(batch['format'], 'TokenForgeCatalogPairReportBatch')
        self.assertEqual(batch['results'], [grant_only_comparison, compared, empty_comparison, compared])
        self.assertFalse(empty_comparison['current']['clientVerified'])
        self.assertEqual(empty_comparison['events'], [])
        for invalid in (['--scope-evidence', *(['--pair', APP, RESOURCE] * 51)],
                        ['--pair', APP, RESOURCE], ['--timeline', '--pair', APP, 'bad-id'],
                        ['--timeline', '--pair', APP, RESOURCE, '--app-id', APP]):
            error = subprocess.run([*args, *invalid], capture_output=True, timeout=20)
            self.assertEqual(error.returncode, 2)
            self.assertFalse(error.stdout)

        self.write(plan_path.name, dict(plan, includeGrantOnlyPairs=True))
        v2_bundle, v2_receipt = self.prepare('grant-only-lookup', plan_path, first)
        replay = self.run_command('replay', '--catalog-repo', self.repo, '--bundle', v2_bundle,
                                  '--bundle-sha256', v2_receipt['bundleSha256'])
        self.assertEqual(replay['auditSha256'], digest(v2_bundle / 'audit.json'))
        self.assertEqual(replay['retainedInputCount'], 2)
        v2_audit = json.loads((v2_bundle / 'audit.json').read_bytes())
        self.assertEqual(v2_audit['schemaVersion'], 2)
        self.assertEqual(v2_audit['coverage']['grantOnlyPairs'], 1)
        self.assertEqual(v2_audit['coverage']['observations'], audit['coverage']['observations'])
        grant_pair, = (row for row in v2_audit['pairs'] if row['AppId'] == RESOURCE)
        self.assertEqual(grant_pair['ResourceId'], RESOURCE)
        self.assertEqual(grant_pair['tokenScopeObservations'], [])
        grant_event, = grant_pair['tenantConsentEvidence']['observations']
        self.assertIsNone(grant_event['ScopesBefore'])
        self.assertEqual(grant_event['ScopesAfter'], [])
        self.assertEqual([source['sha256'] for source in grant_event['sources']], [captures[1]['sha256']])
        self.assertNotIn('GrantId', grant_event)
        original_provenance = json.loads(subprocess.check_output([*args, '--grant-provenance'], timeout=20))
        self.assertEqual(original_provenance['current']['matchedGrantObservations'], 2)
        self.assertEqual(original_provenance['current']['excludedGrantObservations'], 1)
        v2_args = [*args[:-4], '--review-bundle', v2_bundle, '--grant-provenance', '--review-bundle-sha256']
        provenance_raw = subprocess.check_output([*v2_args, v2_receipt['bundleSha256']], timeout=20)
        provenance = json.loads(provenance_raw)
        self.assertEqual(provenance['format'], 'TokenForgeCatalogGrantProvenance')
        self.assertEqual(provenance['baseline']['captureSha256'], [])
        self.assertEqual(provenance['current']['captureSha256'], sorted(row['sha256'] for row in captures))
        self.assertEqual(provenance['current']['matchedGrantObservations'], 3)
        self.assertEqual(provenance['current']['grantOnlyPairs'], 1)
        self.assertEqual(provenance['current']['excludedGrantObservations'], 0)
        self.assertEqual(provenance['current']['observationsWithAddedScopes'], 1)
        self.assertEqual(provenance['current']['observationsWithRemovedScopes'], 1)
        self.assertNotIn(b'synthetic-private-grant-id', provenance_raw)
        if binary := os.environ.get('TOKENFORGE_REVIEW_TEST_BINARY'):
            lookup = self.installed_lookup(Path(binary), v2_bundle, self.pin, RESOURCE, RESOURCE, True)
            self.assertEqual(lookup['Audit']['TokenScopeObservations'], [])
            self.assertEqual(lookup['Audit']['TenantConsentEvidence']['observations'], [grant_event])
            self.assertEqual(lookup['EvidenceSummary'], {
                'SnapshotTrust': 'manifestVerified', 'LookupStatus': 'matched',
                'TokenScopeStatus': 'noMatchInSuppliedAudit', 'TenantConsentStatus': 'observed',
            })
            manifest = json.loads((v2_bundle / 'trusted-v3.json').read_bytes())
            for field, value in [('AddedScopes', ['False.Read']),
                                 ('sources', [dict(grant_event['sources'][0], sha256='0' * 64)])]:
                with self.subTest(invalid_grant_field=field):
                    original = grant_event[field]
                    grant_event[field] = value
                    audit_path = self.repo / 'invalid-grant-audit.json'
                    self.write(audit_path.name, v2_audit)
                    grant_event[field] = original
                    manifest_path = self.repo / 'invalid-grant-manifest.json'
                    self.write(manifest_path.name, dict(manifest, PrivateAuditSha256=digest(audit_path)))
                    result = subprocess.run([binary, 'catalog', 'get', '--id', RESOURCE, '--resource', RESOURCE,
                                             '--snapshot', v2_bundle / 'snapshot', '--revision', self.pin,
                                             '--trusted-manifest', manifest_path, '--private-scope-audit', audit_path],
                                            capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, 1, result.stderr.decode())
                    self.assertFalse(result.stdout)

        # A plausible but altered scope delta can be made internally consistent
        # with the minimized audit and receipt, but it does not match the source.
        grant_event.update(ScopesBefore=['Unobserved.Read'], AddedScopes=[], RemovedScopes=['Unobserved.Read'])
        changed_pin = reseal_audit(v2_bundle, v2_audit)
        self.run_command('verify', '--bundle', v2_bundle, '--bundle-sha256', changed_pin)
        denied = subprocess.run([*v2_args, changed_pin], capture_output=True, timeout=20)
        self.assertEqual(denied.returncode, 1)
        self.assertIn(b'grant rows do not reproduce', denied.stderr)
        self.assertFalse(denied.stdout)

        ended, ended_summary = self.prepare('outside-grant-window', self.plan(), (bundle, receipt))
        expired = json.loads(subprocess.check_output(
            [sys.executable, '-B', report, '--catalog-repo', self.repo, '--baseline', bundle,
             '--baseline-sha256', receipt['bundleSha256'], '--review-bundle', ended,
             '--review-bundle-sha256', ended_summary['bundleSha256'], '--timeline',
             '--app-id', RESOURCE, '--resource-id', RESOURCE], timeout=20))
        historical, = expired['events']
        self.assertEqual(set(historical['rounds']), {'baseline'})
        self.assertEqual(expired['current']['grantCaptureCount'], 0)
        decision = self.decision(receipt['bundleSha256'], self.case(bundle, 'SignInAudience'))
        reviewed = self.review((bundle, receipt), 'reviewed-grants', decision)
        final, final_summary = self.prepare('final-grant-window', self.plan(), reviewed)
        chain = (sys.executable, '-B', report, '--catalog-repo', self.repo, '--baseline', first[0],
                 '--baseline-sha256', first[1]['bundleSha256'], '--review-bundle', final,
                 '--review-bundle-sha256', final_summary['bundleSha256'], '--timeline',
                 '--app-id', RESOURCE, '--resource-id', RESOURCE)
        via = ('--via-round', bundle, receipt['bundleSha256'], '--via-round', reviewed[0], reviewed[1]['bundleSha256'])
        raw_chain = subprocess.check_output([*chain, *via], timeout=20)
        self.assertEqual(raw_chain, subprocess.check_output([*chain, *via], timeout=20))
        extended = json.loads(raw_chain)
        chain_batch = json.loads(subprocess.check_output(
            [*chain[:-4], *via, '--pair', RESOURCE, RESOURCE], timeout=20))
        self.assertEqual(chain_batch['results'], [extended])
        self.assertEqual([row['bundleSha256'] for row in extended['intermediateRounds']],
                         [receipt['bundleSha256'], reviewed[1]['bundleSha256']])
        retained, = extended['events']
        self.assertEqual(set(retained['rounds']), {'intermediate-1', 'intermediate-2'})
        self.assertEqual(extended['current']['grantCaptureCount'], 0)
        for broken in (via[:3], (*via[3:], *via[:3]), (*via, *via[:3]), (*via[:5], '0' * 64)):
            result = subprocess.run([*chain, *broken], capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 1, result.stderr.decode())
            self.assertFalse(result.stdout)
        # The review-only round refers to the same audit digest as its predecessor.
        # It still has to supply valid bytes even when that audit was already read.
        reviewed_audit = reviewed[0] / 'audit.json'
        self.assertEqual(reviewed_audit.read_bytes(), raw)
        reviewed_audit.write_bytes(raw + b'\n')
        result = subprocess.run([*chain, *via], capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 1, result.stderr.decode())
        self.assertFalse(result.stdout)
        reviewed_audit.write_bytes(raw)
        if binary := os.environ.get('TOKENFORGE_REVIEW_TEST_BINARY'):
            lookup = self.installed_lookup(Path(binary), bundle, self.pin)
            self.assertEqual(lookup['Audit']['TenantConsentEvidence']['observations'], observations)

        captures.reverse()
        self.write(plan_path.name, plan)
        reordered, _ = self.prepare('reordered-grants', plan_path, first)
        self.assertEqual((reordered / 'audit.json').read_bytes(), raw)
        plan['inputs']['approvedGrantAudits']['sameTenant'] = False
        self.write(plan_path.name, plan)
        self.prepare('unattested-grants', plan_path, first, ok=False)
        self.assertFalse((self.repo / 'unattested-grants').exists())
        plan['inputs']['approvedGrantAudits']['sameTenant'] = True
        plan['inputs']['approvedGrantAudits']['captures'].append(captures[0])
        self.write(plan_path.name, plan)
        self.prepare('duplicate-grants', plan_path, first, ok=False)
        self.assertFalse((self.repo / 'duplicate-grants').exists())
        plan['inputs']['approvedGrantAudits']['captures'].pop()
        plan['inputs']['approvedGrantAudit'] = captures[0]
        self.write(plan_path.name, plan)
        self.prepare('mixed-grant-inputs', plan_path, first, ok=False)
        self.assertFalse((self.repo / 'mixed-grant-inputs').exists())

    def make_native_snapshot(self):
        snapshot = json.loads((self.repo / 'applications.json').read_bytes())
        for app, row in snapshot['Applications'].items():
            row.update(AppId=app)
            row.setdefault('Records', {})
        snapshot['Applications'][RESOURCE]['Records']['Discovery///'] = {'Attributes': {'SourceClaims': [
            {'Name': 'Synthetic resource', 'Location': 'https://example.org/declared',
             'Evidence': 'PublishedFixture', 'Grants': [{'ResourceId': APP, 'Scopes': ['Declared.Only']}]},
        ]}}
        self.write('applications.json', snapshot)
        self.write('applications.non-verified.json', {
            'Format': 'TokenForgeNonVerifiedApplications', 'SchemaVersion': 1, 'Applications': {},
        })
        path = 'applications.verified-evidence.json'
        evidence = json.loads((self.repo / path).read_bytes())
        for row in evidence['Applications'].values():
            row.update(EvidenceSource='Synthetic ownership', ObservedAtUtc='2026-11-22')
        self.write(path, evidence)
        (self.repo / 'seed-audit.json').unlink()
        self.commit()
        self.baseline.write_bytes(subprocess.check_output([
            sys.executable, '-B', FILES / 'scripts/Measure-TokenForgeObservedClientAudit.py',
            '--catalog-repo', self.repo, '--catalog-commit', self.pin,
        ], timeout=20))

        return snapshot, evidence

    @unittest.skipUnless(os.environ.get('TOKENFORGE_REVIEW_TEST_MODULE'),
                         'Supply the installed module manifest and run with the installed Python wheel')
    def test_installed_grant_only_scope_batch(self):
        import tokenforge_catalog

        self.assertTrue(Path(tokenforge_catalog.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()))
        binary = Path(os.environ['TOKENFORGE_REVIEW_TEST_BINARY']).resolve(strict=True)
        module = Path(os.environ['TOKENFORGE_REVIEW_TEST_MODULE']).resolve(strict=True)
        self.make_native_snapshot()
        first = self.prepare('before-grants', self.plan())
        event = {'Result': 'success', 'ClientAppId': RESOURCE, 'ResourceAppId': RESOURCE, 'GrantId': None}
        capture = self.repo / 'grants.json'
        self.write(capture.name, {'Format': 'TokenForgeGrantConsentAuditInput', 'SchemaVersion': 2, 'Events': [
            dict(event, Activity='Remove delegated permission grant', ObservedAt='2026-12-10T03:00:00Z',
                 ScopesBefore=None, ScopesAfter=[]),
            dict(event, Activity='Add delegated permission grant', ObservedAt='2026-12-11T03:00:00Z',
                 ScopesBefore=[], ScopesAfter=['Example.Read']),
            dict(event, Activity='Remove delegated permission grant', ObservedAt='2026-12-12T03:00:00Z',
                 ScopesBefore=['Example.Read'], ScopesAfter=[]),
        ]})
        plan_path = self.plan()
        plan = json.loads(plan_path.read_bytes())
        plan['includeGrantOnlyPairs'] = True
        plan['inputs']['approvedGrantAudits'] = {'sameTenant': True, 'captures': [
            {'file': capture.name, 'sha256': digest(capture)},
        ]}
        self.write(plan_path.name, plan)
        bundle, _ = self.prepare('binding-review', plan_path, first)
        snapshot, audit, manifest = (bundle / name for name in ('snapshot', 'audit.json', 'trusted-v3.json'))
        self.assertEqual(json.loads(audit.read_bytes())['schemaVersion'], 2)
        miss = FIXTURE['EXCLUDED']
        pairs = [(RESOURCE, RESOURCE), (miss, RESOURCE), (APP, RESOURCE), (RESOURCE, RESOURCE)]
        cli = [binary, 'catalog']
        options = ['--snapshot', snapshot, '--revision', self.pin, '--private-scope-audit', audit,
                   '--evidence-summary']
        pair_args = [arg for app, resource in pairs for arg in ('--pair', f'{app}/{resource}')]
        work = self.repo / 'consumer'
        work.mkdir()

        def native(operation, pin, args):
            return subprocess.run([*cli, operation, *options, '--trusted-manifest', pin, *args],
                                  cwd=work, capture_output=True, timeout=15)

        def python_batch(pin):
            binding = tokenforge_catalog.PublishedCatalog(snapshot, self.pin, executable=binary,
                                                          trusted_manifest=pin)
            return binding.get_scope_evidence_batch(pairs, private_scope_audit=audit, evidence_summary=True)

        script = self.repo / 'binding.ps1'
        script.write_text(r"""
param($Module, $InputFile)
$ErrorActionPreference = 'Stop'
Import-Module -Name $Module
$options = Get-Content -LiteralPath $InputFile -Raw | ConvertFrom-Json -AsHashtable
Find-TokenForgeApplicationEvidence @options | ConvertTo-Json -Depth 67 -Compress
""", encoding='utf-8')

        def powershell(pin):
            settings = self.repo / 'binding.json'
            self.write(settings.name, {'NativeExecutablePath': str(binary), 'SnapshotPath': str(snapshot),
                                       'CatalogRevision': self.pin, 'TrustedManifestPath': str(pin),
                                       'PrivateScopeAuditPath': str(audit), 'EvidenceSummary': True,
                                       'ScopePairs': [f'{app}/{resource}' for app, resource in pairs]})
            return subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-File', script, module, settings],
                                  cwd=work, capture_output=True, timeout=30)

        batch = native('get-scope-many', manifest, pair_args)
        self.assertEqual(batch.returncode, 0, batch.stderr.decode())
        expected = json.loads(batch.stdout)
        rows = []
        for app, resource in pairs:
            single = native('get', manifest, ['--id', app, '--resource', resource])
            self.assertEqual(single.returncode, 0, single.stderr.decode())
            rows.append({'AppId': app, 'ResourceId': resource, 'Result': json.loads(single.stdout)})
        self.assertEqual(expected['Results'], rows)

        grant, absent = (row['Result'] for row in rows[:2])
        self.assertEqual(grant['AnonymousObservations'], [])
        self.assertEqual(grant['Audit']['TokenScopeObservations'], [])
        self.assertEqual(grant['EvidenceSummary'], {
            'SnapshotTrust': 'manifestVerified', 'LookupStatus': 'matched',
            'TokenScopeStatus': 'noMatchInSuppliedAudit', 'TenantConsentStatus': 'observed',
        })
        events = grant['Audit']['TenantConsentEvidence']['observations']
        self.assertEqual([
            (row['ObservedAt'], row['ScopesBefore'], row['ScopesAfter'], row['AddedScopes'], row['RemovedScopes'])
            for row in sorted(events, key=lambda row: row['ObservedAt'])
        ], [
            ('2026-12-10T03:00:00.0000000Z', None, [], None, None),
            ('2026-12-11T03:00:00.0000000Z', [], ['Example.Read'], ['Example.Read'], []),
            ('2026-12-12T03:00:00.0000000Z', ['Example.Read'], [], [], ['Example.Read']),
        ])
        self.assertEqual(absent['EvidenceSummary']['LookupStatus'], 'noMatchInSuppliedEvidence')
        self.assertIsNone(absent['Audit']['TokenScopeObservations'])
        self.assertIsNone(absent['Audit']['TenantConsentEvidence'])
        self.assertEqual(python_batch(manifest), expected)
        ps = powershell(manifest)
        self.assertEqual(ps.returncode, 0, ps.stderr.decode())
        self.assertEqual(json.loads(ps.stdout), expected)

        wrong_pin = self.repo / 'wrong-audit-pin.json'
        self.write(wrong_pin.name, dict(json.loads(manifest.read_bytes()), PrivateAuditSha256='0' * 64))
        blocked = native('get-scope-many', wrong_pin, pair_args)
        self.assertEqual(blocked.returncode, 1, blocked.stderr.decode())
        self.assertEqual(blocked.stdout, b'')
        self.assertEqual(json.loads(blocked.stderr)['Code'], 'OperationFailed')
        with self.assertRaises(subprocess.CalledProcessError) as error:
            python_batch(wrong_pin)
        self.assertEqual(error.exception.returncode, blocked.returncode)
        self.assertEqual(error.exception.stdout, b'')
        self.assertEqual(error.exception.stderr, blocked.stderr)
        ps = powershell(wrong_pin)
        self.assertEqual(ps.returncode, 1, ps.stderr.decode())
        self.assertEqual(ps.stdout, b'')
        self.assertIn(b'Native published catalog query failed.', ps.stderr)

    def test_scope_comparison_keeps_declarations_bound_to_each_catalog(self):
        first, first_receipt = self.prepare('before-declaration-change', self.plan())
        snapshot = json.loads((self.repo / 'applications.json').read_bytes())
        claim = snapshot['Applications'][APP]['Records']['Discovery///']['Attributes']['SourceClaims'][0]
        claim['Grants'] = [{'ResourceId': RESOURCE, 'Scopes': ['New.Read']},
                           {'ResourceId': RESOURCE, 'Scopes': []},
                           {'ResourceId': RESOURCE, 'Scopes': None}]
        self.write('applications.json', snapshot)
        self.commit()
        second, second_receipt = self.prepare('after-declaration-change', self.plan(), (first, first_receipt))
        result = json.loads(subprocess.check_output([
            sys.executable, '-B', FILES / 'scripts/Report-TokenForgeCatalogRefresh.py',
            '--catalog-repo', self.repo, '--baseline', first, '--baseline-sha256', first_receipt['bundleSha256'],
            '--review-bundle', second, '--review-bundle-sha256', second_receipt['bundleSha256'],
            '--scope-evidence', '--app-id', APP, '--resource-id', RESOURCE,
        ], timeout=20))
        declared = {json.dumps(row['scopes']): row['rounds'] for row in result['declarations']}
        old_pin = digest(first / 'snapshot/applications.json')
        new_pin = digest(second / 'snapshot/applications.json')
        self.assertEqual(declared, {
            '["Declared.Read"]': {'baseline': old_pin},
            '["New.Read"]': {'current': new_pin},
            '[]': {'current': new_pin},
            'null': {'current': new_pin},
        })
        self.assertEqual(result['baseline']['catalogCommit'], first_receipt['catalogCommit'])
        self.assertEqual(result['current']['catalogCommit'], self.pin)

    def test_token_freshness_uses_observation_dates_and_pinned_sources(self):
        first, first_receipt = self.prepare('before-freshness', self.plan())
        fixture = FIXTURE['FIXTURE']
        observation = fixture['observation']
        self.write(fixture['FIRST'], fixture['chunk'](
            observation(ObservedAt='2026-11-12T00:00:00Z', Scopes=['Example.Read']),
            observation(ObservedAt='2026-12-01T00:00:00Z', Scopes=['Recent.Read'], SignatureValidated=True),
        ))
        self.write(fixture['SECOND'], fixture['chunk'](
            observation(ObservedAt='2026-10-13T00:00:00Z', Scopes=['Example.Read'], SignatureValidated=True),
            observation(ObservedAt='2026-12-13T00:00:00Z', Scopes=['Example.Read', 'Future.Read'], SignatureValidated=True),
        ))
        self.commit()
        second, second_receipt = self.prepare('after-freshness', self.plan(), (first, first_receipt))
        args = [sys.executable, '-B', FILES / 'scripts/Report-TokenForgeCatalogRefresh.py',
                '--catalog-repo', self.repo, '--baseline', first, '--baseline-sha256', first_receipt['bundleSha256'],
                '--review-bundle', second, '--review-bundle-sha256', second_receipt['bundleSha256'], '--token-freshness']
        raw = subprocess.check_output([*args, '--token-freshness-days', '30'], timeout=20)
        self.assertEqual(raw, subprocess.check_output([*args, '--token-freshness-days', '30'], timeout=20))
        result = json.loads(raw)
        self.assertEqual(result['asOf'], '2026-12-12')
        self.assertEqual(result['current']['statuses'], {'recent': 1, 'stale': 1, 'futureOnly': 1})
        self.assertEqual(result['current']['pairScopesWithFutureObservations'], 2)
        self.assertEqual(result['current']['pairScopesWithSignatureValidatedObservation'], 2)
        example, future, removed = result['reviewQueue']
        self.assertEqual([row['scope'] for row in result['reviewQueue']], ['Example.Read', 'Future.Read', 'openid'])
        self.assertEqual(example['current']['ageDays'], 30)
        self.assertEqual(example['current']['latestObservation']['sourceSha256'], digest(self.repo / fixture['FIRST']))
        self.assertEqual(example['current']['latestObservation']['observedAt'], '2026-11-12T00:00:00.0000000Z')
        self.assertEqual(example['current']['latestSignatureValidated']['observedAt'], '2026-10-13T00:00:00.0000000Z')
        self.assertEqual(example['current']['latestFuture']['observedAt'], '2026-12-13T00:00:00.0000000Z')
        self.assertIsNone(future['current']['latestSignatureValidated'])
        self.assertIsNone(removed['current'])
        self.assertIn({'baseline': 'stale', 'current': 'absentFromSuppliedAudit', 'count': 1}, result['statusChanges'])
        limited = json.loads(subprocess.check_output([*args, '--token-freshness-limit', '1'], timeout=20))
        self.assertEqual(limited['staleAfterDays'], 365)
        self.assertEqual(limited['matchingReviewItems'], 3)
        self.assertEqual([row['scope'] for row in limited['reviewQueue']], ['Example.Read'])
        queue_path = self.repo / 'token-freshness.json'
        queue_path.write_bytes(raw)
        page_args = [*args[:-1], '--scope-evidence']
        page = json.loads(subprocess.check_output(
            [*page_args, '--pair-queue', queue_path, digest(queue_path)], timeout=20))
        exact = json.loads(subprocess.check_output([*page_args, '--pair', APP, RESOURCE], timeout=20))
        self.assertEqual(page['results'], exact['results'])
        self.assertEqual(page['queue']['matchingPairs'], 1)
        self.assertEqual(page['queue']['materializedPairs'], 1)
        self.assertEqual(page['queue']['matchingScopeRows'], 3)
        self.assertEqual(page['queue']['materializedScopeRows'], 3)
        self.assertEqual(page['queue']['staleAfterDays'], 30)
        self.assertIsNone(page['queue']['nextOffset'])
        self.write(queue_path.name, limited)
        partial = json.loads(subprocess.check_output(
            [*page_args, '--pair-queue', queue_path, digest(queue_path)], timeout=20))
        self.assertEqual(partial['results'], exact['results'])
        self.assertIsNone(partial['queue']['matchingPairs'])
        self.assertEqual(partial['queue']['materializedPairs'], 1)
        self.assertEqual(partial['queue']['matchingScopeRows'], 3)

    def test_token_only_freshness_filters_current_exact_scope_support(self):
        first, first_receipt = self.prepare('before-token-only', self.plan())
        fixture = FIXTURE['FIXTURE']
        observation = fixture['observation']
        self.write(fixture['FIRST'], fixture['chunk'](
            observation(Scopes=['Declared.Read', 'declared.Read', 'Grant.Before', 'Grant.After']),
            observation(ObservedAt='2026-12-11T00:00:00Z', Scopes=['Recent.Read', 'Future.Read']),
        ))
        self.write(fixture['SECOND'], fixture['chunk'](
            observation(ObservedAt='2026-12-13T00:00:00Z', Scopes=['Future.Read', 'Future.Only']),
        ))
        grant = {'Activity': 'Add delegated permission grant', 'ObservedAt': '2026-12-10T00:00:00Z',
                 'Result': 'success', 'ClientAppId': APP, 'ResourceAppId': RESOURCE,
                 'GrantId': 'synthetic-grant', 'ScopesBefore': ['Grant.Before'], 'ScopesAfter': ['Grant.After']}
        self.write('token-only-grants.json', {'Format': 'TokenForgeGrantConsentAuditInput', 'SchemaVersion': 2,
                                             'Events': [grant, dict(grant, ResourceAppId=APP,
                                                                    ScopesAfter=['declared.Read'])]})
        self.commit()
        plan_path = self.plan()
        plan = json.loads(plan_path.read_bytes())
        plan['inputs']['approvedGrantAudits'] = {'sameTenant': True, 'captures': [
            {'file': 'token-only-grants.json', 'sha256': digest(self.repo / 'token-only-grants.json')},
        ]}
        self.write(plan_path.name, plan)
        second, second_receipt = self.prepare('after-token-only', plan_path, (first, first_receipt))
        args = [sys.executable, '-B', FILES / 'scripts/Report-TokenForgeCatalogRefresh.py',
                '--catalog-repo', self.repo, '--baseline', first, '--baseline-sha256', first_receipt['bundleSha256'],
                '--review-bundle', second, '--review-bundle-sha256', second_receipt['bundleSha256']]
        options = ['--token-freshness', '--token-freshness-days', '60']
        default = json.loads(subprocess.check_output([*args, *options], timeout=20))
        filter_option = '--token-freshness-token-only'
        filtered = json.loads(subprocess.check_output([*args, *options, filter_option], timeout=20))
        self.assertNotIn('reviewFilter', default)
        self.assertEqual(filtered['reviewFilter'], 'tokenOnly')
        for field in ('baseline', 'current', 'statusChanges'):
            self.assertEqual(filtered[field], default[field])
        self.assertEqual(filtered['reviewQueue'], [row for row in default['reviewQueue']
                                                  if row['scope'] in ('Future.Only', 'Future.Read', 'declared.Read')])
        self.assertEqual(filtered['matchingReviewItems'], 3)
        limited = json.loads(subprocess.check_output(
            [*args, *options, filter_option, '--token-freshness-limit', '1'], timeout=20))
        self.assertEqual(limited['matchingReviewItems'], 3)
        self.assertEqual(limited['reviewQueue'], filtered['reviewQueue'][:1])

        queue_path = self.repo / 'filtered.json'
        self.write(queue_path.name, filtered)
        page = json.loads(subprocess.check_output(
            [*args, '--scope-evidence', '--pair-queue', queue_path, digest(queue_path)], timeout=20))
        self.assertEqual(page['queue']['reviewFilter'], 'tokenOnly')
        self.assertEqual(page['queue']['matchingPairs'], 1)
        self.assertEqual(page['queue']['matchingScopeRows'], 3)
        invalid = subprocess.run([*args, filter_option], capture_output=True, timeout=20)
        self.assertEqual(invalid.returncode, 2)
        self.assertIn(b'Use token freshness options with --token-freshness', invalid.stderr)

    def test_token_provenance_checks_export_digests_rows_and_exclusions(self):
        baseline, first = self.prepare('provenance-baseline', self.plan())
        current, second = self.prepare('provenance-current', self.plan(), (baseline, first))
        args = [sys.executable, '-B', FILES / 'scripts/Report-TokenForgeCatalogRefresh.py',
                '--catalog-repo', self.repo, '--baseline', baseline, '--baseline-sha256', first['bundleSha256'],
                '--review-bundle', current, '--token-provenance', '--review-bundle-sha256']
        original = subprocess.check_output([*args, second['bundleSha256']], timeout=20)
        clean = json.loads(original)
        self.assertEqual(clean['current']['matchedObservations'], 2)
        self.assertEqual(clean['current']['signatureValidatedObservations'], 1)
        self.assertEqual(clean['current']['excludedObservations'], 3)
        original_audit = (current / 'audit.json').read_bytes()
        for changed, diagnostic in (
                ('inventory', b'pinned scope export paths and digests'),
                ('row', b'token rows do not reproduce'),
                ('excluded', b'excluded observation count')):
            with self.subTest(changed=changed):
                audit = json.loads(original_audit)
                if changed == 'inventory':
                    audit['scopeSources'][0]['sha256'] = '0' * 64
                elif changed == 'row':
                    audit['pairs'][0]['tokenScopeObservations'][0]['SourcePath'] = FIXTURE['FIXTURE']['SECOND']
                else:
                    audit['coverage']['excludedObservations'] += 1
                pin = reseal_audit(current, audit)
                # The locally resealed bundle remains internally consistent.
                self.run_command('verify', '--bundle', current, '--bundle-sha256', pin)
                result = subprocess.run([*args, pin], capture_output=True, timeout=20)
                self.assertEqual(result.returncode, 1)
                self.assertIn(diagnostic, result.stderr)
                self.assertFalse(result.stdout)

    def test_rebase_preflight_lists_all_blockers_without_writing_candidate(self):
        fixture = FIXTURE['FIXTURE']
        path = fixture['FIRST']
        chunk = json.loads((self.repo / path).read_bytes())
        chunk['Observations'].extend((fixture['observation'](APP, APP), fixture['observation'](RESOURCE, APP)))
        self.write(path, chunk)
        snapshot, evidence = self.make_native_snapshot()
        older = self.readback('2026-12-09', 'AzureADMyOrg')
        newer = self.readback('2026-12-12', 'AzureADMultipleOrgs')
        first, baseline = self.prepare('prior-round', self.plan(older, newer, dict(older, appId=RESOURCE),
                                                                dict(newer, appId=RESOURCE)))
        pin = baseline['bundleSha256']
        choices = self.run_command('cases', '--bundle', first, '--bundle-sha256', pin, '--actionable')['cases']
        self.assertEqual(len(choices), 2)
        acceptance = self.repo / 'selection.json'
        self.write(acceptance.name, {'format': 'TokenForgePrivateAudienceAcceptance', 'schemaVersion': 1,
                                     'reviewBundleSha256': pin, 'acceptedOn': '2026-12-12',
                                     'decisions': [{'caseId': row['caseId'], 'caseEvidenceSha256': row['evidenceSha256'],
                                                    'claimSha256': row['eligibleClaimSha256'][0],
                                                    'reason': 'Synthetic approved observation.'} for row in choices]})
        executable = (sys.executable, '-B', FILES / 'scripts/Stage-TokenForgeCatalogAudienceReview.py')
        candidate = self.repo / 'prior-candidate'
        raw = subprocess.check_output([*executable, 'stage', '--catalog-repo', self.repo, '--review-bundle', first,
                                       '--review-bundle-sha256', pin, '--acceptance', acceptance,
                                       '--acceptance-sha256', digest(acceptance), '--output', candidate], timeout=20)
        previous = json.loads(raw)
        del snapshot['Applications'][RESOURCE]
        del evidence['Applications'][RESOURCE]
        evidence['Applications'][APP]['SignInAudience'] = 'AzureADMyOrg'
        self.write('applications.json', snapshot)
        self.write('applications.verified-evidence.json', evidence)
        self.git('add', '--', 'applications.json', 'applications.verified-evidence.json')
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-qm', 'Advance the public fixture')
        self.pin = self.git('rev-parse', 'HEAD')
        next_round, summary = self.prepare('next-round', self.plan(as_of='2026-12-13'), (first, baseline))
        refs = self.git('show-ref')
        object_counts = self.git('count-objects', '-v')
        arguments = ('--catalog-repo', self.repo, '--review-bundle', next_round,
                     '--review-bundle-sha256', summary['bundleSha256'],
                     '--previous-candidate', candidate, '--previous-candidate-sha256', previous['candidateBundleSha256'])
        raw = subprocess.check_output([*executable, 'preflight', *arguments], timeout=20)
        self.assertEqual(raw, subprocess.check_output([*executable, 'preflight', *arguments], timeout=20))
        result = json.loads(raw)
        self.assertFalse(result['canCarryAll'])
        self.assertEqual(result['blockedCount'], 2)
        rows = {row['appId']: row for row in result['decisions']}
        self.assertEqual(rows[APP]['blockers'], ['publishedAudienceChanged'])
        self.assertEqual(rows[APP]['changedPublicFields'], ['SignInAudience'])
        self.assertEqual(rows[RESOURCE]['blockers'], ['verifiedMembershipChanged', 'outsideReviewCohort'])
        self.assertEqual(result['earliestAcceptanceDate'], '2026-12-13')
        self.assertEqual(result['rollback']['catalogCommit'], previous['candidateCommit'])
        self.assertEqual(refs, self.git('show-ref'))
        self.assertEqual(object_counts, self.git('count-objects', '-v'))

    def test_successive_refresh_confirms_supersedes_and_measures_grant_only_pair(self):
        snapshot, evidence = self.make_native_snapshot()

        def execute(script, *args, ok=True, error_code=1):
            result = subprocess.run([sys.executable, '-B', FILES / 'scripts' / script,
                                     *args, '--catalog-repo', self.repo], capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0 if ok else error_code, result.stderr.decode())
            return result.stdout

        def stage(source, output, previous=None, *, ok=True, case_source=None, rebase=False):
            bundle, summary = source
            case_bundle, case_summary = case_source or source
            candidate = self.repo / output
            plan = json.loads((bundle / 'plan.json').read_bytes())
            rows = self.run_command('cases', '--bundle', case_bundle, '--bundle-sha256',
                                    case_summary['bundleSha256'], '--actionable')['cases']
            decisions = []
            if not rebase:
                row, = rows
                decisions.append({'caseId': row['caseId'], 'caseEvidenceSha256': row['evidenceSha256'],
                                  'claimSha256': row['eligibleClaimSha256'][0], 'reason': 'Synthetic dated readback'})
            self.write('acceptance.json', {
                'format': 'TokenForgePrivateAudienceAcceptance', 'schemaVersion': 1,
                'reviewBundleSha256': summary['bundleSha256'], 'acceptedOn': plan['asOf'],
                'decisions': decisions,
            })
            acceptance = self.repo / 'acceptance.json'
            chain = () if previous is None else ('--previous-candidate', previous[0],
                                                '--previous-candidate-sha256', previous[1]['candidateBundleSha256'])
            common = ('--review-bundle', bundle, '--review-bundle-sha256', summary['bundleSha256'], *chain,
                      *(['--rebase'] if rebase else []))
            tool = 'Stage-TokenForgeCatalogAudienceReview.py'
            raw = execute(tool, 'stage', *common, '--acceptance', acceptance,
                          '--acceptance-sha256', digest(acceptance), '--output', candidate, ok=ok)
            if not ok:
                self.assertFalse(raw)
                self.assertFalse(candidate.exists())
                return
            receipt = json.loads(raw)
            self.assertEqual(raw, execute(tool, 'verify', *common, '--candidate', candidate,
                                          '--candidate-sha256', receipt['candidateBundleSha256']))
            return candidate, receipt

        refs = self.git('show-ref')
        historical = self.readback('2026-12-01', 'AzureADMyOrg')
        observed = self.readback('2026-12-10', 'AzureADMultipleOrgs')
        first = self.prepare('round-1', self.plan(historical, observed))
        one = stage(first, 'candidate-1')
        no_new = self.prepare('round-no-new', self.plan(), first)
        filtered = self.run_command('cases', '--bundle', no_new[0], '--bundle-sha256', no_new[1]['bundleSha256'],
                                    '--actionable', '--previous-candidate', one[0],
                                    '--previous-candidate-sha256', one[1]['candidateBundleSha256'])
        self.assertEqual(filtered['count'], 0)
        stage(no_new, 'candidate-no-new', one, ok=False)
        stage(no_new, 'candidate-rebase-without-new-public', one, rebase=True, ok=False)
        self.write('consent.json', {'Format': 'TokenForgeGrantConsentAuditInput', 'SchemaVersion': 2, 'Events': [
            {'Activity': 'Remove delegated permission grant', 'ObservedAt': '2026-12-12T03:00:00Z',
             'Result': 'success', 'ClientAppId': RESOURCE, 'ResourceAppId': RESOURCE,
             'GrantId': 'synthetic-grant', 'ScopesBefore': [], 'ScopesAfter': []},
            {'Activity': 'Remove delegated permission grant', 'ObservedAt': '2026-12-12T03:00:00Z',
             'Result': 'success', 'ClientAppId': RESOURCE, 'ResourceAppId': APP,
             'GrantId': 'synthetic-grant-unknown', 'ScopesBefore': None, 'ScopesAfter': None},
        ]})
        confirmed = self.readback('2026-12-12', 'AzureADMultipleOrgs')
        plan_path = self.plan(confirmed)
        plan = json.loads(plan_path.read_bytes())
        plan['inputs']['approvedGrantAudit'] = {'file': 'consent.json', 'sha256': digest(self.repo / 'consent.json')}
        self.write(plan_path.name, plan)
        second = self.prepare('round-2', plan_path, first)
        two = stage(second, 'candidate-2', one)
        self.assertEqual(two[1]['parentCommit'], one[1]['candidateCommit'])
        self.assertEqual(two[1]['rollback']['trustedManifestSha256'], digest(one[0] / 'trusted-v3.json'))
        same = stage(second, 'candidate-2-repeat', one)
        self.assertEqual(same[1], two[1])

        report_args = ('--baseline', first[0], '--baseline-sha256', first[1]['bundleSha256'],
                       '--review-bundle', second[0], '--review-bundle-sha256', second[1]['bundleSha256'],
                       '--candidate', two[0], '--candidate-sha256', two[1]['candidateBundleSha256'],
                       '--previous-candidate', one[0], '--previous-candidate-sha256', one[1]['candidateBundleSha256'])
        raw = execute('Report-TokenForgeCatalogRefresh.py', *report_args)
        self.assertEqual(raw, execute('Report-TokenForgeCatalogRefresh.py', *report_args))
        packet = json.loads(raw)
        self.assertEqual(packet['review']['candidate']['changes'][0]['decision'], 'confirmed')
        token = packet['current']['coverage']['bySource']['tokenObservation']
        self.assertEqual((token['records'], token['signatureValidatedRecords']), (2, 1))
        scopes = {(row['appId'], row['resourceId']): row['sources'] for row in packet['pairs']}
        self.assertEqual(scopes[RESOURCE, RESOURCE]['directoryGrantEvent']['scopes'], [])
        self.assertIsNone(scopes[RESOURCE, APP]['directoryGrantEvent']['scopes'])
        self.assertEqual(scopes[RESOURCE, APP]['publishedPermissionClaim']['scopes'], ['Declared.Only'])
        self.assertEqual(scopes[RESOURCE, RESOURCE]['tokenObservation']['records'], 0)
        self.assertEqual(packet['delta']['newlyKnownPairScopesBySource']['directoryGrantEvent'], 1)
        self.assertTrue(any(row['stagedInCandidate'] for row in packet['review']['queue']))
        source_args = ('--baseline', first[0], '--baseline-sha256', first[1]['bundleSha256'],
                       '--review-bundle', second[0], '--review-bundle-sha256', second[1]['bundleSha256'], '--sources')
        attribution = execute('Report-TokenForgeCatalogRefresh.py', *source_args)
        self.assertEqual(attribution, execute('Report-TokenForgeCatalogRefresh.py', *source_args))
        by_source = json.loads(attribution)
        provenance = json.loads(execute('Report-TokenForgeCatalogRefresh.py',
                                        *source_args[:-1], '--grant-provenance'))
        self.assertEqual(provenance['current']['captureSha256'], [digest(self.repo / 'consent.json')])
        self.assertEqual(provenance['current']['matchedGrantObservations'], 0)
        self.assertEqual(provenance['current']['excludedGrantObservations'], 2)
        self.assertEqual(by_source['categoryTotals']['tokenObservation']['namedPairScopes']['current'], 2)
        token_sources = [row for row in by_source['sources'] if row['category'] == 'tokenObservation']
        self.assertEqual(len(token_sources), 2)
        self.assertTrue(all(row['units']['namedPairScopes']['onlyCurrentSource'] == 0 for row in token_sources))
        grant_source, = [row for row in by_source['sources'] if row['category'] == 'directoryGrantEvent']
        self.assertEqual(grant_source['units']['pairsWithEvidence']['newToEvidenceCategory'], 2)
        self.assertEqual(grant_source['units']['pairsWithKnownScopes']['newToEvidenceCategory'], 1)
        self.assertEqual(grant_source['units']['namedPairScopes']['current'], 0)
        readback_source = next(row for row in by_source['sources']
                               if row['source'] == f"approvedDirectoryReadback {digest(self.repo / 'capture.json')}")
        self.assertEqual(readback_source['units']['fieldValues']['addedToSource'], 1)
        self.assertEqual(readback_source['units']['fieldValues']['newToEvidenceCategory'], 0)
        self.assertNotIn(b'synthetic-grant-unknown', attribution)
        self.assertNotIn(b'AzureADMultipleOrgs', attribution)
        saved = self.repo / 'refresh.json'
        saved.write_bytes(raw)
        report_tool = 'Report-TokenForgeCatalogRefresh.py'
        saved_args = ('--saved-report', saved, '--saved-report-sha256', digest(saved))
        summary = execute(report_tool, *saved_args, '--summary')
        self.assertEqual(summary, execute(report_tool, *report_args, '--summary'))
        compact = json.loads(summary)
        self.assertNotIn('pairs', compact)
        self.assertEqual(compact['review']['actionableCaseCount'], 0)
        self.assertEqual(compact['delta']['bySource']['directoryGrantEvent']['changedPairs'], 2)
        exact = json.loads(execute(report_tool, *saved_args, '--app-id', RESOURCE, '--resource-id', RESOURCE))
        self.assertEqual(exact['pairs'][0]['sources'], scopes[RESOURCE, RESOURCE])
        self.assertEqual(len(exact['pairs']), 1)
        self.assertNotIn('resources', exact['application'])
        self.assertTrue(exact['resourceVerified'])
        absent = json.loads(execute(report_tool, *saved_args, '--app-id', APP, '--resource-id', APP))
        self.assertIsNotNone(absent['application'])
        self.assertEqual(absent['pairs'], [])
        self.assertEqual(absent['review']['candidateCommit'], two[1]['candidateCommit'])
        missing = json.loads(execute(report_tool, *saved_args, '--app-id', FIXTURE['EXCLUDED']))
        selectors_to_compare = ((APP, None), (RESOURCE, APP), (RESOURCE, RESOURCE),
                                (APP, APP), (APP, FIXTURE['EXCLUDED']), (FIXTURE['EXCLUDED'], RESOURCE),
                                (FIXTURE['EXCLUDED'], None), (RESOURCE, RESOURCE))
        batch_args = []
        expected = []
        for app_id, resource_id in selectors_to_compare:
            with self.subTest(app_id=app_id, resource_id=resource_id):
                selectors = ('--app-id', app_id)
                batch_args += ['--lookup', app_id.upper()]
                if resource_id is not None:
                    selectors += ('--resource-id', resource_id)
                    batch_args.append(resource_id)
                single = execute(report_tool, *saved_args, *selectors)
                self.assertEqual(execute(report_tool, *report_args, *selectors), single)
                expected.append(json.loads(single))
        self.assertEqual(json.loads(execute(report_tool, *saved_args, *batch_args)), expected)
        maximum = ('--lookup', APP) * 25
        self.assertEqual(json.loads(execute(report_tool, *saved_args, *maximum)), [expected[0]] * 25)
        bad_format = self.repo / 'wrong-refresh-format.json'
        bad_format.write_text(json.dumps(packet | {'format': 'OtherReport'}))
        for invalid in (
                (*saved_args, *maximum, '--lookup', APP),
                (*saved_args, '--lookup'),
                (*saved_args, '--lookup', APP, 'invalid'),
                (*saved_args, '--lookup', APP, RESOURCE, APP),
                (*saved_args, '--lookup', APP, '--app-id', APP),
                (*saved_args, '--lookup', APP, '--resource-id', RESOURCE),
                (*saved_args, '--lookup', APP, '--summary'),
                (*saved_args, '--lookup', APP, '--timeline'),
                (*report_args, '--lookup', APP),
                (*saved_args, *source_args[:-1], '--lookup', APP),
                ('--saved-report', saved, '--lookup', APP)):
            with self.subTest(invalid=invalid):
                self.assertEqual(execute(report_tool, *invalid, ok=False, error_code=2), b'')
        for invalid in (
                ('--saved-report', saved, '--saved-report-sha256', '0' * 64, '--lookup', APP),
                ('--saved-report', bad_format, '--saved-report-sha256', digest(bad_format), '--lookup', APP)):
            with self.subTest(invalid=invalid):
                self.assertEqual(execute(report_tool, *invalid, ok=False), b'')
        malformed_queue = self.repo / 'malformed-refresh-queue.json'
        for case_id in ([], {}):
            review = packet['review']
            malformed = packet | {'review': review | {'queue': [review['queue'][0] | {'caseId': case_id}]}}
            malformed_queue.write_text(json.dumps(malformed))
            pinned = ('--saved-report', malformed_queue, '--saved-report-sha256', digest(malformed_queue))
            for flag in ('--app-id', '--lookup'):
                with self.subTest(case_id=case_id, flag=flag):
                    self.assertEqual(execute(report_tool, *pinned, flag, APP, ok=False), b'')
        self.assertIsNone(missing['application'])
        self.assertFalse(execute(report_tool, '--saved-report', saved, '--saved-report-sha256', '0' * 64, '--summary', ok=False))

        changed = self.readback('2026-12-13', 'AzureADandPersonalMicrosoftAccount')
        third = self.prepare('round-3', self.plan(changed, as_of='2026-12-13'), second)
        three = stage(third, 'candidate-3', two)
        self.assertEqual(json.loads((three[0] / 'candidate-diff.json').read_bytes())[0]['decision'], 'superseded')
        tied = self.prepare('round-tied', self.plan(changed, self.readback('2026-12-13', 'AzureADMyOrg'),
                                                   as_of='2026-12-13'), second)
        stage(tied, 'candidate-tied', two, ok=False, case_source=third)
        self.assertEqual(self.git('show-ref'), refs)

        def audience(path):
            audit = json.loads((path / 'audit.json').read_bytes())
            return next(row['after']['SignInAudience'] for row in audit['clients'] if row['AppId'] == APP)

        result = audience(three[0])
        self.assertEqual(result['reviewedValue']['value'], changed['signInAudience'])
        self.assertEqual([item['source']['evidenceDate'] for item in result['reviewHistory']],
                         ['2026-12-10', '2026-12-12'])
        self.assertEqual(len(audience(two[0])['reviewHistory']), 1)
        self.assertEqual(result['status'], 'conflicting')

        def bump_public(filename, document):
            self.write(filename, document)
            self.git('add', '--', filename)
            self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                     'commit', '-qm', 'Advance public catalog fixture')
            self.pin = self.git('rev-parse', 'HEAD')

        attrs = snapshot['Applications'][APP]['Records']['Discovery///']['Attributes']
        attrs['SourceClaims'][0]['Name'] = 'Fresh public catalog label'
        bump_public('applications.json', snapshot)
        new_public = self.prepare('round-new-public', self.plan(as_of='2026-12-14'), third)
        preflight = json.loads(execute('Stage-TokenForgeCatalogAudienceReview.py', 'preflight',
                                       '--review-bundle', new_public[0],
                                       '--review-bundle-sha256', new_public[1]['bundleSha256'],
                                       '--previous-candidate', three[0],
                                       '--previous-candidate-sha256', three[1]['candidateBundleSha256']))
        self.assertTrue(preflight['canCarryAll'])
        self.assertEqual(preflight['carryableCount'], 1)
        stage(new_public, 'candidate-implicit-rebase', three, ok=False)
        rebased = stage(new_public, 'candidate-rebased', three, rebase=True)
        self.assertEqual(rebased[1]['parentCommit'], self.pin)
        self.assertEqual(rebased[1]['rollback']['catalogCommit'], three[1]['candidateCommit'])
        self.assertEqual(rebased[1]['rollback']['trustedManifestSha256'], digest(three[0] / 'trusted-v3.json'))
        migrated = audience(rebased[0])
        self.assertEqual(migrated['reviewedValue'], result['reviewedValue'])
        self.assertEqual(migrated['reviewHistory'], result['reviewHistory'])
        self.assertEqual((rebased[0] / 'snapshot/applications.json').read_bytes(),
                         (new_public[0] / 'snapshot/applications.json').read_bytes())
        self.assertEqual(json.loads((rebased[0] / 'candidate-diff.json').read_bytes())[0]['decision'], 'carried')
        rebase_report = execute('Report-TokenForgeCatalogRefresh.py', '--baseline', third[0],
                                '--baseline-sha256', third[1]['bundleSha256'], '--review-bundle', new_public[0],
                                '--review-bundle-sha256', new_public[1]['bundleSha256'], '--candidate', rebased[0],
                                '--candidate-sha256', rebased[1]['candidateBundleSha256'], '--previous-candidate', three[0],
                                '--previous-candidate-sha256', three[1]['candidateBundleSha256'], '--rebase')
        self.assertEqual(json.loads(rebase_report)['review']['candidate']['changes'][0]['decision'], 'carried')

        resumed = self.prepare('round-resumed', self.plan(self.readback('2026-12-15', 'AzureADMyOrg'),
                                                         as_of='2026-12-15'), new_public)
        continued = stage(resumed, 'candidate-continued-after-rebase', rebased)
        self.assertEqual(continued[1]['parentCommit'], rebased[1]['candidateCommit'])
        self.assertEqual(audience(continued[0])['reviewedValue']['value'], 'AzureADMyOrg')

        evidence['Applications'][APP]['SignInAudience'] = 'AzureADMyOrg'
        bump_public('applications.verified-evidence.json', evidence)
        changed_public = self.prepare('round-public-audience-change', self.plan(as_of='2026-12-16'), resumed)
        stage(changed_public, 'candidate-public-conflict', continued, rebase=True, ok=False)
        if binary := os.environ.get('TOKENFORGE_REVIEW_TEST_BINARY'):
            self.check_installed_review(Path(binary), (one, two, three, rebased))

    def installed_lookup(self, binary, path, revision, app_id=APP, resource_id=RESOURCE, evidence_summary=False):
        options = ['--snapshot', path / 'snapshot', '--revision', revision,
                   '--trusted-manifest', path / 'trusted-v3.json', '--private-scope-audit', path / 'audit.json']
        if evidence_summary:
            options.append('--evidence-summary')
        cli = json.loads(subprocess.check_output([
            binary, 'catalog', 'get', *options, '--id', app_id, '--resource', resource_id,
        ], timeout=10))
        requests = [
            {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-11-25'}},
            {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
            {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/call', 'params': {'name': 'get_scope_evidence',
             'arguments': {'appId': app_id, 'resourceId': resource_id}}},
            {'jsonrpc': '2.0', 'id': 3, 'method': 'ping'},
        ]
        mcp = subprocess.run([binary, 'catalog', 'mcp', *options],
                             input=''.join(json.dumps(row) + '\n' for row in requests),
                             capture_output=True, text=True, timeout=15)
        self.assertEqual(mcp.returncode, 0, mcp.stderr)
        frames = {frame['id']: frame for frame in map(json.loads, mcp.stdout.splitlines())}
        self.assertEqual(frames[2]['result']['structuredContent'], cli)
        self.assertEqual(frames[3]['result'], {})
        return cli

    def check_installed_review(self, binary, candidates):
        def lookup(candidate):
            path, receipt = candidate
            return self.installed_lookup(binary, path, receipt['candidateCommit'])

        old, confirmed, new, rebased = map(lookup, candidates)
        self.assertEqual(old['Audit']['Metadata']['SignInAudience']['reviewedValue']['value'], 'AzureADMultipleOrgs')
        self.assertEqual(confirmed['Audit']['Metadata']['SignInAudience']['reviewedValue']['source']['evidenceDate'],
                         '2026-12-12')
        self.assertEqual(new['Audit']['Metadata']['SignInAudience']['reviewedValue']['value'],
                         'AzureADandPersonalMicrosoftAccount')
        self.assertEqual(len(new['Audit']['Metadata']['SignInAudience']['reviewHistory']), 2)
        self.assertEqual(rebased['Audit']['Metadata']['SignInAudience']['reviewHistory'],
                         new['Audit']['Metadata']['SignInAudience']['reviewHistory'])
        self.assertEqual(lookup(candidates[2]), new)
        self.assertEqual(lookup(candidates[1]), confirmed)
        self.assertEqual(lookup(candidates[0]), old)

    def test_refuses_changed_input_pin_and_output_collision(self):
        plan = self.plan(self.readback('2026-12-12', 'AzureADMyOrg'))
        bundle, summary = self.prepare('stage', plan)
        original = (bundle / 'BUNDLE.json').read_bytes()
        self.prepare('stage', plan, ok=False)
        self.assertEqual((bundle / 'BUNDLE.json').read_bytes(), original)
        (self.repo / 'capture.json').write_text('{}')
        blocked, _ = self.prepare('blocked', plan, ok=False)
        self.assertFalse(blocked.exists())
        (bundle / 'snapshot/applications.json').write_text('{}')
        self.run_command('verify', '--bundle', bundle, '--bundle-sha256', summary['bundleSha256'], ok=False)

    def test_inventory_streams_bounded_regular_files(self):
        with patch.object(sys, 'path', [str(SCRIPT.parent), *sys.path]):
            module = runpy.run_path(str(SCRIPT))
        inventory = module['inventory']
        file_digest = module['file_digest']
        error = module['ReviewInputError']
        root = self.repo / 'inventory'
        root.mkdir()
        first = root / 'first.json'
        second = root / 'second.json'
        first.write_bytes(b'0123456789')
        second.write_bytes(b'abcdefghij')
        with patch.dict(inventory.__globals__, HASH_CHUNK_BYTES=4, MAX_FILE=10, MAX_BUNDLE=20):
            self.assertEqual(inventory(root), {first.name: digest(first), second.name: digest(second)})
            self.assertEqual(file_digest(first, 10, digest(first)), (digest(first), 10))
            with self.assertRaisesRegex(error, 'independent pin'):
                file_digest(first, 10, '0' * 64)
            second.write_bytes(b'abcdefghijk')
            with self.assertRaisesRegex(error, 'aggregate byte limit'):
                inventory(root)
            with self.assertRaisesRegex(error, 'bounded regular file'):
                file_digest(second, 10)
        # The reader also enforces its limit after opening the file.
        with patch.dict(file_digest.__globals__, open_evidence=lambda *_, **__: io.BytesIO(b'0123456789')):
            with self.assertRaisesRegex(error, 'exceeds its size limit'):
                file_digest(first, 9)
        second.unlink()
        second.symlink_to(first)
        with self.assertRaisesRegex(error, 'invalid object'):
            inventory(root)

    def test_streamed_intake_enforces_actual_budget_and_discards_failed_rounds(self):
        with patch.object(sys, 'path', [str(SCRIPT.parent), *sys.path]):
            module = runpy.run_path(str(SCRIPT))
        copy_inputs = module['copy_inputs']
        copy_evidence = module['copy_evidence']
        transaction = module['output_transaction']
        error = module['ReviewInputError']
        plan = self.plan()
        document = json.loads(plan.read_bytes())
        first = self.repo / 'first.json'
        second = self.repo / 'second.json'
        first.write_bytes(b'0123456789')
        second.write_bytes(b'abcdefghij')
        first_ref = {'file': first.name, 'sha256': digest(first)}
        document['inputs'] = {'approvedConfigurationReadback': first_ref, 'approvedGrantAudit': first_ref,
                              'microsoftTable': {'file': second.name, 'sha256': digest(second)}}
        self.write(plan.name, document)
        pin = digest(plan)

        def intake(output):
            return transaction(output, lambda stage: copy_inputs(stage, plan, pin))

        output = self.repo / 'exact'
        blocked = self.repo / 'blocked'
        with patch.dict(copy_inputs.__globals__, HASH_CHUNK_BYTES=4, MAX_INTAKE=20):
            intake(output)
            self.assertEqual({path.name for path in (output / 'inputs').iterdir()}, {first.name, second.name})
            for source in (first, second):
                target = output / 'inputs' / source.name
                self.assertEqual(target.read_bytes(), source.read_bytes())
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual((output / 'inputs').stat().st_mode & 0o777, 0o700)
            with self.assertRaises(FileExistsError):
                copy_evidence(second, output / 'inputs' / first.name, 10, digest(second))
            self.assertEqual((output / 'inputs' / first.name).read_bytes(), first.read_bytes())
            open_evidence = module['open_evidence']
            for contents, message in ((b'abcdefghijk', 'exceeds its size limit'),
                                      (b'abcdefghi', 'independent pin'),
                                      (b'abcdefghix', 'independent pin')):
                def open_changed(path, limit, **kwargs):
                    return io.BytesIO(contents) if path == second else open_evidence(path, limit, **kwargs)

                with patch.dict(copy_inputs.__globals__, open_evidence=open_changed):
                    with self.assertRaisesRegex(error, message):
                        intake(blocked)
                self.assertFalse(blocked.exists())
                self.assertEqual(list(self.repo.glob('.tokenforge-review-*')), [])

    def test_checks_scope_and_case_time_binding(self):
        first = self.prepare('first', self.plan())
        earlier, _ = self.prepare('earlier', self.plan(as_of='2026-12-11'), first, ok=False)
        self.assertFalse(earlier.exists())
        missed = self.case(first[0], 'SignInAudience')
        decision = self.decision('0' * 64, missed)
        self.review(first, 'wrong-bundle', decision, ok=False)
        (first[0] / 'extra.json').write_text('{}')
        self.run_command('verify', '--bundle', first[0], '--bundle-sha256', first[1]['bundleSha256'], ok=False)


if __name__ == '__main__':
    unittest.main()
