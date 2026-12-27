"""Exercise the standalone health CLI with synthetic Linux worker trees."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'Get-TokenForgeLabWorkerHealth.py'
NOW = '2026-12-27T09:17:14Z'
PRIVATE = 'PRIVATE-DO-NOT-EMIT'
COMMIT = 'a' * 40


def write(path, doc):
    data = json.dumps(doc).encode() + b'\n'
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def snapshot(root):
    return {path: (path.stat().st_mtime_ns, path.read_bytes() if path.is_file() else None)
            for path in root.rglob('*')}


class LabWorkerHealth(unittest.TestCase):
    def setUp(self):
        tree = tempfile.TemporaryDirectory(prefix=PRIVATE)
        self.addCleanup(tree.cleanup)
        self.root = Path(tree.name)
        for name in ('logs', 'publication', 'state'):
            (self.root / name).mkdir()
        self.last = self.root / 'logs/last-status.json'
        self.doc = {'catalogPublication': {'blocked': 0, 'catalogCommit': COMMIT, 'contradicted': 0,
                                           'reasons': {}, 'status': 'NoWork'},
                    'exitCode': 0, 'finishedAt': '2026-12-27T08:17:14Z', 'lookedUp': 0, 'status': 'NoWork'}
        write(self.last, self.doc)
        self.saved = self.root / 'preflight.json'
        self.preflight = {'status': 'Clear', 'catalogCommit': COMMIT, 'runs': [], 'partialRuns': [],
                          'transactions': []}

    def invoke(self, *options, code=0):
        result = subprocess.run([sys.executable, '-I', '-B', '-S', SCRIPT, '--root', self.root, '--now', NOW, *options],
                                capture_output=True, text=True, timeout=5, env={'PATH': ''})
        for token in (PRIVATE, COMMIT, str(self.root), 'Traceback'):
            self.assertNotIn(token, result.stdout + result.stderr)
        self.assertEqual(result.returncode, code, result)
        if code == 1:
            self.assertEqual(result.stdout, '')
            return
        self.assertEqual(result.stderr, '')
        report = json.loads(result.stdout)
        self.assertEqual(report['status'], 'Attention' if code else 'Healthy')
        self.assertEqual(bool(report['issues']), bool(code))
        return report

    def test_healthy_no_work_is_read_only(self):
        before = snapshot(self.root)
        report = self.invoke('--max-age-seconds', '3600')
        self.assertEqual(report['lastJob']['ageSeconds'], 3600)
        self.assertEqual(report['catalogPublication']['status'], 'NoWork')
        self.assertEqual(report['journal']['pending'], 0)
        self.assertEqual(report['preflight'], {'status': 'NotProvided'})
        self.assertEqual(snapshot(self.root), before)

    def test_age_and_failures(self):
        self.assertIn('StaleRun', self.invoke('--max-age-seconds', '3599', code=2)['issues'])
        self.doc.update(finishedAt='2026-12-27T09:17:14.001+00:00', exitCode=1, message=PRIVATE)
        write(self.last, self.doc)
        self.assertCountEqual(self.invoke(code=2)['issues'], ['FutureRun', 'JobFailed'])
        for status in ('Partial', 'Failed', 'Error'):
            self.doc.update(status=status, exitCode=0, finishedAt=NOW)
            write(self.last, self.doc)
            self.assertIn('JobFailed', self.invoke(code=2)['issues'])

    def test_invalid_registration_flag_suppresses_stale_run(self):
        write(self.last, dict(self.doc, registrationBlocked='yes'))
        report = self.invoke('--max-age-seconds', '3599', code=2)
        self.assertIsNone(report['lastJob'])
        self.assertEqual(report['issues'], ['InvalidLastStatus'])

    def test_invalid_lookup_count_suppresses_job_observations(self):
        self.doc.update(finishedAt='2026-12-27T10:17:14Z', exitCode=1, registrationBlocked=True)
        for value in ('0', False, -1, None, 1):
            with self.subTest(lookedUp=value):
                write(self.last, dict(self.doc, lookedUp=value))
                report = self.invoke(code=2)
                self.assertIsNone(report['lastJob'])
                self.assertEqual(report['issues'], ['InvalidLastStatus'])

    def test_only_failed_or_error_jobs_can_omit_lookup_count(self):
        del self.doc['lookedUp']
        for status in ('Failed', 'Error', 'NoWork', 'Complete', 'Partial'):
            with self.subTest(status=status):
                write(self.last, dict(self.doc, status=status))
                report = self.invoke(code=2)
                if status in ('Failed', 'Error'):
                    self.assertEqual(report['issues'], ['JobFailed'])
                    self.assertNotIn('lookedUp', report['lastJob'])
                else:
                    self.assertEqual(report['issues'], ['InvalidLastStatus'])
                    self.assertIsNone(report['lastJob'])

    def test_missing_root(self):
        missing = self.root / 'missing'
        report = self.invoke('--root', missing, code=2)
        self.assertEqual(report['issues'], ['InvalidRoot'])
        self.assertFalse(missing.exists())

    def test_invalid_last_status_and_preflight_are_reported_together(self):
        write(self.last, dict(self.doc, status='Failed', lookedUp='bad'))
        write(self.saved, dict(self.preflight, status='Blocked', runs=None))
        report = self.invoke('--preflight-json', self.saved, code=2)
        self.assertIsNone(report['lastJob'])
        self.assertIsNone(report['preflight'])
        self.assertCountEqual(report['issues'], ['InvalidLastStatus', 'InvalidPreflight'])

    def test_blocked_promotions_and_registration(self):
        self.doc.update(status='Complete', lookedUp=2, registrationBlocked=True, run=PRIVATE)
        self.doc['catalogPublication'] = {'status': 'Published', 'commit': COMMIT, 'blocked': 2,
                                          'contradicted': 1, 'reasons': {'IncompleteRun': 1, PRIVATE: 1}}
        write(self.last, self.doc)
        os.mkfifo(self.root / 'state/registration-pending.json')
        report = self.invoke(code=2)
        self.assertCountEqual(report['issues'], ['PublicationBlocked', 'RegistrationBlocked', 'RegistrationPending'])
        self.assertEqual(report['catalogPublication']['reasons'], {'IncompleteRun': 1, 'Other': 1})

    def test_publication_states_independent_of_successful_job(self):
        for status, issue in [('Blocked', 'PublicationBlocked'), ('Failed', 'PublicationFailed'),
                              ('ReconciliationRequired', 'PublicationReconciliationRequired'),
                              (PRIVATE, 'InvalidPublication')]:
            self.doc['catalogPublication'] = {'status': status, 'catalogCommit': COMMIT, 'commit': COMMIT}
            write(self.last, self.doc)
            report = self.invoke(code=2)
            self.assertEqual(report['lastJob']['exitCode'], 0)
            self.assertEqual(report['issues'], [issue])

    def test_invalid_fields_do_not_hide_independent_checks(self):
        self.doc.update(finishedAt=PRIVATE)
        self.doc['catalogPublication'].update(status='Blocked')
        write(self.last, self.doc)
        self.assertCountEqual(self.invoke(code=2)['issues'], ['InvalidLastStatus', 'PublicationBlocked'])
        self.doc.update(finishedAt=NOW)
        self.doc['catalogPublication'].update(status='Published', commit=COMMIT, state='reconciliation-required')
        write(self.last, self.doc)
        self.assertEqual(self.invoke(code=2)['issues'], ['InvalidPublication'])
        (self.root / 'state').rmdir()
        self.assertCountEqual(self.invoke(code=2)['issues'],
                              ['InvalidPublication', 'InvalidState', 'IncompleteDiskScan'])

    def test_saved_preflight_blocks_even_when_job_had_zero_rows(self):
        self.preflight.update(status='Blocked', runs=[{'run': PRIVATE, 'reason': 'UnboundPartial'}])
        write(self.saved, self.preflight)
        report = self.invoke('--preflight-json', self.saved, code=2)
        self.assertEqual(report['lastJob']['lookedUp'], 0)
        self.assertEqual(report['catalogPublication']['blocked'], 0)
        self.assertEqual(report['issues'], ['PreflightBlocked'])
        self.assertEqual(report['preflight']['status'], 'Blocked')
        self.assertEqual(report['preflight']['runReasons'], {'UnboundPartial': 1})

    def test_partial_runs_are_informational_and_unavailable_tip_blocks(self):
        self.preflight.update(partialRuns=[{'run': PRIVATE, 'failure': 'LookupFailed'}])
        write(self.saved, self.preflight)
        self.assertEqual(self.invoke('--preflight-json', self.saved)['preflight']['partialRuns'], 1)
        self.preflight.update(status='Blocked', reason='RemoteTipUnavailable', catalogCommit=None,
                              transactions=[{'status': 'ReconciliationRequired', 'receipt': PRIVATE,
                                             'reason': 'ResolutionPending'}])
        write(self.saved, self.preflight)
        report = self.invoke('--preflight-json', self.saved, code=2)
        self.assertTrue(report['preflight']['remoteTipUnavailable'])
        self.assertEqual(report['preflight']['pendingTransactions'], 1)
        self.assertEqual(report['preflight']['transactionReasons'], {'ResolutionPending': 1})

    def test_invalid_or_inconsistent_preflight(self):
        for doc in (None, {}, dict(self.preflight, transactions=[{'status': 'ReconciliationRequired'}]),
                    dict(self.preflight, runs=[{'reason': PRIVATE}]), dict(self.preflight, partialRuns=[None])):
            write(self.saved, doc)
            self.assertEqual(self.invoke('--preflight-json', self.saved, code=2)['issues'], ['InvalidPreflight'])

    def test_legacy_preflight_fields_are_optional_and_aggregated(self):
        def check(code):
            write(self.saved, self.preflight)
            return self.invoke('--preflight-json', self.saved, code=code)['preflight']

        older = check(0)
        self.assertEqual(older['acknowledgedRuns'], 0)
        self.assertIsNone(older['registrationPending'])
        row = {'run': '20261226T010000Z-' + PRIVATE, 'reviewedAt': NOW}
        self.preflight.update(acknowledgedRuns=[row], registrationPending=False)
        self.assertEqual(check(0)['acknowledgedRuns'], 1)
        self.preflight.update(status='Blocked', registrationPending=True,
                              runs=[{'reason': 'InvalidLegacyEmptyReview'}])
        summary = check(2)
        self.assertIs(summary['registrationPending'], True)
        self.assertEqual(summary['runReasons'], {'InvalidLegacyEmptyReview': 1})

    def test_inconsistent_legacy_reports_fail_closed(self):
        row = {'run': '20261226T010000Z-' + PRIVATE, 'reviewedAt': NOW}
        for fields in ([{'registrationPending': value} for value in (True, 0, None, PRIVATE)] +
                       [{'acknowledgedRuns': value} for value in
                        (None, {}, [None], [{}], [row, row], [dict(row, note=PRIVATE)],
                         [dict(row, reviewedAt=PRIVATE)], [dict(row, run='../bad')])] +
                       [{'acknowledgedRuns': [row], 'partialRuns': [dict(row, failure='LookupFailed')]}]):
            with self.subTest(fields=fields):
                write(self.saved, self.preflight | fields)
                report = self.invoke('--preflight-json', self.saved, code=2)
                self.assertEqual(report['issues'], ['InvalidPreflight'])
                self.assertIsNone(report['preflight'])

    def test_disk_thresholds_and_exclusions(self):
        state = self.root / 'state'
        auth = state / '.auth-private'
        auth.mkdir()
        (state / 'loop').symlink_to(self.root)
        before = self.invoke()['disk']['usedBytes']
        (state / 'lookups.sqlite').write_bytes(b'x' * 65536)
        used = self.invoke()['disk']['usedBytes']
        self.assertGreater(used, before)
        (auth / 'ignored').write_bytes(b'x' * 65536)
        self.assertEqual(self.invoke('--max-bytes', str(used))['disk']['usedBytes'], used)
        report = self.invoke('--max-bytes', str(before), '--min-free-bytes', str(2**63), code=2)
        self.assertCountEqual(report['issues'], ['DiskLimitExceeded', 'LowFreeSpace'])

    def review(self, suffix, *, attempted=True, legacy=False):
        work = self.root / 'publication' / f'review-{PRIVATE}-{suffix}'
        work.mkdir()
        auth = {'policy': 'PaseoMicrosoftOwnerV1', 'candidate': COMMIT, 'expectedParent': 'b' * 40,
                'reviewSha256': 'c' * 64, 'sourceRuns': {}}
        if not legacy:
            auth['state'] = 'prepared'
        pin = write(work / 'authorization.json', auth)
        if attempted:
            write(work / 'attempted.json', {'state': 'attempted', 'authorizationSha256': pin})
        return work, pin, {'commit': COMMIT, 'receipt': work.name}

    def test_confirmed_and_ready_journals(self):
        for i, (status, legacy) in enumerate([('Published', False), ('AlreadyPublished', True),
                                              ('PublishedThenAdvanced', False), ('Ready', False), ('Ready', True)]):
            work, _, result = self.review(i, attempted=not legacy and status != 'Ready', legacy=legacy)
            if not legacy:
                result['state'] = 'prepared' if status == 'Ready' else 'confirmed'
            write(work / 'result.json', dict(result, status=status, tip='d' * 40))
        self.assertEqual(self.invoke()['journal']['states'], {'Confirmed': 3, 'Ready': 2})

    def test_missing_and_unverifiable_records_count_once_each(self):
        self.review('attempt')
        self.review('prepared', attempted=False)
        self.review('legacy', attempted=False, legacy=True)
        (self.root / 'publication/review-empty').mkdir()
        work, _, result = self.review('missing-marker', attempted=False)
        write(work / 'result.json', dict(result, state='confirmed', status='Published'))
        work, _, result = self.review('bad-pin')
        write(work / 'attempted.json', {'state': 'attempted', 'authorizationSha256': '0' * 64})
        work, _, result = self.review('torn')
        (work / 'result.json').write_text('{"note":"' + PRIVATE)
        work, _, result = self.review('wrong-commit')
        write(work / 'result.json', dict(result, state='confirmed', status='Published', commit='d' * 40))
        report = self.invoke(code=2)
        self.assertEqual(report['journal'], {'reviews': 8, 'pending': 8,
                         'states': {'AttemptWithoutResult': 2, 'PreparedWithoutResult': 1, 'UnverifiableJournal': 5}})

    def test_resolution_requires_matching_audit_and_replaced_result(self):
        for decision in ('confirmed', 'abandoned'):
            work, pin, result = self.review(decision)
            original = dict(result, state='reconciliation-required', status='ReconciliationRequired')
            write(work / 'result.json', original)
            self.assertEqual(self.invoke(code=2)['journal']['states']['ReconciliationRequired'], 1)
            resolved = dict(result, state='resolved-' + decision, status='Resolved' + decision.title(),
                            authorizationSha256=pin, resolvedAt=NOW, tip='b' * 40, note=PRIVATE)
            write(work / 'resolution.json', dict(resolved, previousResult=original))
            before = snapshot(self.root)
            self.assertEqual(self.invoke(code=2)['journal']['states']['ResolutionPending'], 1)
            self.assertEqual(snapshot(self.root), before)
            write(work / 'result.json', resolved)
            self.assertEqual(self.invoke()['journal']['states'][resolved['status']], 1)
        write(work / 'result.json', dict(resolved, note='changed'))
        self.assertEqual(self.invoke(code=2)['journal']['states']['UnverifiableJournal'], 1)
        (work / 'resolution.json').unlink()
        self.assertEqual(self.invoke(code=2)['journal']['states']['UnverifiableJournal'], 1)

    def test_missing_malformed_and_oversized_status(self):
        self.last.unlink()
        self.assertEqual(self.invoke(code=2)['issues'], ['InvalidLastStatus'])
        tail = json.dumps(self.doc).encode()[1:]
        for data in (b'\xff', b'[', b'[]', b'{"exitCode":1,' + tail, b'{"key":NaN,' + tail, b'[' * 2000,
                     json.dumps(dict(self.doc, status=PRIVATE)).encode(),
                     json.dumps(dict(self.doc, exitCode=False)).encode(),
                     json.dumps(dict(self.doc, finishedAt='2026-12-27T01:00:00')).encode()):
            self.last.write_bytes(data)
            self.assertEqual(self.invoke(code=2)['issues'], ['InvalidLastStatus'])
        with self.last.open('wb') as stream:
            stream.truncate(9 * 1024 * 1024)
        self.assertEqual(self.invoke(code=2)['issues'], ['InvalidLastStatus'])

    def test_refuse_linked_or_special_inputs_without_following(self):
        self.last.rename(self.saved)
        self.last.symlink_to(self.saved)
        (self.root / 'publication/review-link').symlink_to(self.root)
        self.assertCountEqual(self.invoke(code=2)['issues'], ['InvalidLastStatus', 'PendingJournal'])
        self.last.unlink()
        os.link(self.saved, self.last)
        self.assertIn('InvalidLastStatus', self.invoke(code=2)['issues'])
        self.last.unlink()
        os.mkfifo(self.last)
        self.assertIn('InvalidLastStatus', self.invoke(code=2)['issues'])
        alias = self.root / 'alias'
        alias.symlink_to(self.root)
        self.assertEqual(self.invoke('--root', alias, code=2)['issues'], ['InvalidRoot'])

    def test_invalid_options_are_redacted(self):
        self.invoke('--now', PRIVATE, code=1)
        self.invoke('--max-bytes', '-1', code=1)


if __name__ == '__main__':
    unittest.main()
