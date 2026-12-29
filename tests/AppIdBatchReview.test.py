"""Local integration checks for the AppId review inbox."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'scripts/Review-TokenForgeAppIdBatch.py'
A = '10000000-0000-0000-0000-000000000001'  # Synthetic historical unresolved case
B = '00000000-0000-0000-0000-000000000002'
C = '00000000-0000-0000-0000-000000000003'
NEW_APP = '00000000-0000-4000-8000-000000000004'


def write_json(path, data):
    raw = json.dumps(data).encode()
    path.write_bytes(raw)
    return {'file': path.name, 'sha256': hashlib.sha256(raw).hexdigest()}


class AppIdBatchReview(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        scripts = self.path / 'scripts'
        scripts.mkdir()
        self.tool = Path(shutil.copyfile(TOOL, scripts / TOOL.name))
        for name in ('tokenforge_offline_catalog.py', 'tokenforge_public_membership.py'):
            shutil.copyfile(TOOL.parent / name, scripts / name)
        shutil.copytree(TOOL.parent / 'tokenforge_lib', scripts / 'tokenforge_lib',
                        ignore=shutil.ignore_patterns('__pycache__'))
        docs = self.path / 'docs'
        docs.mkdir()
        write_json(docs / 'discovery-coverage-issue-151.json', {
            'issue': 151, 'candidates': [{'appId': A, 'ownershipReview': None}],
        })
        self.repo = self.path / 'catalog'
        self.repo.mkdir()
        self.git('init', '--quiet')
        self.captures = self.path / 'captures'
        self.captures.mkdir()
        self.state = self.path / 'review.sqlite'
        self.key = self.path / 'reviewer'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', self.key], check=True)
        self.signers = self.path / 'allowed-signers'
        self.signers.write_text('test-reviewer ' + self.key.with_suffix('.pub').read_text())
        self.base = self.catalog()
        self.first = self.job('01', 1)

    def git(self, *args):
        env = {**os.environ, 'GIT_AUTHOR_NAME': 'Fixture', 'GIT_AUTHOR_EMAIL': 'fixture@example.invalid',
               'GIT_COMMITTER_NAME': 'Fixture', 'GIT_COMMITTER_EMAIL': 'fixture@example.invalid'}
        return subprocess.check_output(['git', '-C', str(self.repo), *args], env=env, text=True).strip()

    def catalog(self, public_ids=(A,), claim_ids=None, *, verified_ids=(B,)):
        data = {'resources': [{'resourceId': app} for app in public_ids],
                'microsoftApps': [], 'roadtools': {'apps': {}, 'resourceidentifiers': {}}}
        stamps = []
        for name, capture in data.items():
            pin = write_json(self.captures / (name + '.json'), capture)
            stamps.append({'source': name, 'revision': 'a' * 40, 'sha256': pin['sha256'],
                           'url': name, 'currentIdCount': len(public_ids) if name == 'resources' else 0})
        def catalog_record(app):
            claims = [{'Location': 'resources'}] if app in (public_ids if claim_ids is None else claim_ids) else []
            return {'Records': {'Discovery///': {'Attributes': {'SourceClaims': claims}}}}
        write_json(self.repo / 'applications.json',
                   {'Format': 'TokenForgeApplicationMetadata', 'SchemaVersion': 2, 'Applications': {app: catalog_record(app) for app in verified_ids}})
        write_json(self.repo / 'applications.non-verified.json',
                   {'Format': 'TokenForgeNonVerifiedApplications', 'SchemaVersion': 1,
                    'Applications': {
                        A: {'Disposition': 'Pending', 'CatalogRecord': catalog_record(A)},
                        C: {'Disposition': 'CouldntAdd', 'Evidence': {'Result': 'ExplicitAppRejection'},
                            'CatalogRecord': catalog_record(C)},
                    },
                    'Upstream': stamps})
        write_json(self.repo / 'applications.verified-evidence.json',
                   {'Format': 'TokenForgeVerifiedApplicationEvidence', 'SchemaVersion': 1,
                    'Applications': {app: {'Result': 'AlreadyPresent'} for app in verified_ids}})
        self.git('add', '.')
        self.git('commit', '--quiet', '-m', 'Synthetic catalog')
        return self.git('rev-parse', 'HEAD')

    def job(self, name, day, *, apps=(A, B, C), records=None, catalog=None,
            audience='multi-tenant and personal', sources=None):
        sources = sources or {}
        body = '\n'.join(['<!-- tokenforge-signin-review:v3 -->', *(
            f"- `{app}` | {sources.get(app, 'provisioning')} | {audience} | verified publisher" for app in apps)])
        snapshot = write_json(self.path / f'{name}-issue.json', {'issue': {
            'number': 151, 'html_url': 'https://github.com/nathanmcnulty/TokenForge/issues/151',
            'body': body, 'updated_at': f'2026-11-{day:02d}T01:00:00Z',
        }})
        job = {'format': 'TokenForgeAppIdReviewJob', 'issue': 151, 'snapshot': snapshot,
               'catalogCommit': catalog or self.base, 'captures': 'captures'}
        if records is not None:
            receipt = self.path / f'{name}-receipt.json'
            job['reviewed'] = write_json(receipt, {
                'format': 'TokenForgeReviewedAppIdEvidence', 'schemaVersion': 1, 'issuer': 'test-reviewer',
                'issue': 151, 'records': records,
            })
            subprocess.run(['ssh-keygen', '-Y', 'sign', '-f', self.key, '-n', 'tokenforge-appid-review',
                            receipt], capture_output=True, check=True)
            signature = receipt.with_suffix('.json.sig')
            job['signature'] = {'file': signature.name, 'sha256': hashlib.sha256(signature.read_bytes()).hexdigest()}
        manifest = self.path / f'{name}.job.json'
        write_json(manifest, job)
        return manifest

    def run_cli(self, *args):
        return subprocess.run([sys.executable, '-B', str(self.tool), '--state', str(self.state),
                               '--repo', str(self.repo), '--allowed-signers', str(self.signers),
                               *map(str, args)], capture_output=True, text=True)

    def invoke(self, *args, exit_code=0):
        process = self.run_cli(*args)
        self.assertEqual(process.returncode, exit_code, process.stderr)
        if exit_code:
            self.assertEqual(process.stdout, '')
            return process.stderr
        return json.loads(process.stdout)

    def record(self, outcome, source, ref='e'):
        return {'appId': A, 'observedOn': '2026-11-02', 'outcome': outcome, 'source': source,
                'receiptSha256': ref * 64, 'receiptId': f'{source}-{ref}', 'recordLocator': 'records/0'}

    def test_ledger_and_public_hints_do_not_override_catalog(self):
        result = self.invoke('--job', self.first)
        self.assertEqual(result['counts'], {'MicrosoftOwner': 1, 'Unresolved': 2})
        report = self.invoke('--report')
        self.assertEqual(report['cases'][C]['catalogDisposition'], 'CouldntAdd')
        self.assertEqual(report['cases'][A]['reviewState'], 'Unresolved')
        self.assertEqual(report['cases'][A]['publicMatches'], ['resources'])
        self.assertTrue(report['cases'][A]['historicalUnresolved'])
        self.assertIsNone(report['draftIssueComment'])
        self.assertEqual(self.invoke('--queue')['attention'], [])
        self.assertEqual(self.invoke('--job', self.first)['status'], 'unchanged')
        self.assertEqual(self.invoke('--report'), report)

    def test_new_unresolved_app_is_queued_after_quiet_bootstrap(self):
        self.assertEqual(self.invoke('--job', self.job('00', 1, apps=(C,)))['attention'], 0)
        self.assertEqual(self.invoke('--queue')['attention'], [])
        job = self.job('02', 2, apps=(NEW_APP, C, B))
        self.assertEqual(self.invoke('--job', job)['attention'], 1)
        queue = self.invoke('--queue')['attention']
        self.assertEqual([(item['appId'], item['reasons']) for item in queue], [(NEW_APP, ['NewCase'])])
        self.assertEqual(self.invoke('--job', job)['status'], 'unchanged')
        self.assertEqual(self.invoke('--queue')['attention'], queue)
        self.invoke('--ack', NEW_APP, queue[0]['fingerprint'])
        self.assertEqual(self.invoke('--job', job)['status'], 'unchanged')
        self.invoke('--job', self.job('03', 3, apps=(NEW_APP, C, B)))
        self.assertEqual(self.invoke('--queue')['attention'], [])

    def test_numbered_report_selects_repeatable_public_fallback_batch(self):
        reviewed = '00000000-0000-4000-8000-000000000040'
        nearby = '00000000-0000-4000-8000-000000000041'
        sign_in = '00000000-0000-4000-8000-000000000001'
        combined = '00000000-0000-4000-8000-000000000002'
        sources = {sign_in: 'sign-in', combined: 'sign-in and provisioning'}
        receipt = dict(self.record('Inconclusive', 'CreationRefusal'), appId=reviewed)
        apps = (nearby, C, reviewed, B, NEW_APP, A, sign_in, combined)
        job = self.job('02', 2, apps=apps, records=[receipt], sources=sources)
        run = self.invoke('--job', job)['run']
        pin = json.loads(job.read_text())['snapshot']['sha256']
        before = self.state.read_bytes()
        self.assertEqual(self.invoke('--report', run, '--public-fallback-limit', 1), {
            'format': 'TokenForgePublicFallbackBatch', 'schemaVersion': 1, 'issue': 151,
            'run': run, 'snapshotSha256': pin, 'catalogCommit': self.base,
            'limit': 1, 'eligibleCount': 2, 'appIds': [NEW_APP],
        })
        request = ('--report', run, '--public-fallback-limit', 3)
        batch = self.invoke(*request)
        self.assertEqual(batch['appIds'], [NEW_APP, nearby])
        self.invoke('--report', '--public-fallback-limit', 1, exit_code=2)
        self.invoke('--report', run, '--public-fallback-limit', 0, exit_code=2)
        self.assertEqual(self.state.read_bytes(), before)

        later = self.job('03', 3, apps=reversed(apps), sources=sources, records=[
            dict(self.record('ManagedIdentity', 'ServicePrincipalType'), appId=NEW_APP),
            dict(self.record('NonMicrosoftOwner', 'ServicePrincipalOwner'), appId=nearby),
        ])
        later_run = self.invoke('--job', later)['run']
        self.assertEqual(self.invoke(*request), batch)
        empty = self.invoke('--report', later_run, '--public-fallback-limit', 3)
        self.assertEqual((empty['eligibleCount'], empty['appIds']), (0, []))

    def test_public_fallback_rejects_incompatible_report_and_invalid_pins(self):
        run = self.invoke('--job', self.job('02', 2, apps=(NEW_APP,)))['run']
        report = self.invoke('--report', run)
        for field, value, error in (
                ('format', 'DifferentReport', 'version 1 AppId review report'),
                ('schemaVersion', 2, 'version 1 AppId review report'),
                ('snapshotSha256', None, 'snapshotSha256 pin'),
                ('catalogCommit', 'main', 'catalogCommit pin')):
            with self.subTest(field=field):
                incompatible = dict(report, **{field: value})
                with sqlite3.connect(self.state) as connection:
                    connection.execute('UPDATE review_runs SET report = ? WHERE sequence = ?',
                                       (json.dumps(incompatible), run))
                before = self.state.read_bytes()
                self.assertIn(error, self.invoke(
                    '--report', run, '--public-fallback-limit', 1, exit_code=2))
                self.assertEqual(self.state.read_bytes(), before)

    def pending_new_case(self):
        self.invoke('--job', self.first)
        self.assertEqual(self.invoke('--queue')['attention'], [])
        self.invoke('--job', self.job('02', 2, apps=(A, B, C, NEW_APP)))
        item, = self.invoke('--queue')['attention']
        self.assertEqual(item['appId'], NEW_APP)
        self.assertEqual(item['reviewState'], 'Unresolved')
        self.assertEqual(item['reasons'], ['NewCase'])
        return item

    def verify_new_case(self):
        commit = self.catalog(verified_ids=(B, NEW_APP))
        job = self.job('04', 3, apps=(A, B, C, NEW_APP), catalog=commit)
        result = self.invoke('--job', job)
        case = self.invoke('--report')['cases'][NEW_APP]
        self.assertEqual((case['catalogDisposition'], case['reviewState']), ('Verified', 'MicrosoftOwner'))
        return job, result

    def test_catalog_verification_closes_pending_new_case(self):
        old = self.pending_new_case()
        job, result = self.verify_new_case()
        self.assertEqual(result['attention'], 0)
        self.assertEqual(self.invoke('--queue')['attention'], [])
        self.invoke('--ack', NEW_APP, old['fingerprint'], exit_code=2)
        self.assertEqual(self.invoke('--job', job)['status'], 'unchanged')
        self.assertEqual(self.invoke('--queue')['attention'], [])

    def test_catalog_verification_retains_independent_public_claim(self):
        self.pending_new_case()
        job = self.job('03', 2, apps=(A, B, C, NEW_APP))
        public_id = self.add_public_handoff(job, NEW_APP)
        self.invoke('--job', job)
        old, = self.invoke('--queue')['attention']
        self.assertEqual(old['reasons'], ['NewCase', 'PublicClaim'])

        job, result = self.verify_new_case()
        self.assertEqual(result['attention'], 1)
        current, = self.invoke('--queue')['attention']
        self.assertEqual(current['reasons'], ['PublicClaim'])
        self.assertEqual((current['catalogDisposition'], current['reviewState']), ('Verified', 'MicrosoftOwner'))
        self.assertEqual(current['publicEvidenceIds'], [public_id])
        self.assertEqual(current['catalogEvidence'], {'Result': 'AlreadyPresent'})
        self.assertEqual(current['evidenceNeeded'], [])
        self.assertNotEqual(current['fingerprint'], old['fingerprint'])
        self.invoke('--ack', NEW_APP, old['fingerprint'], exit_code=2)
        self.assertEqual(self.invoke('--job', job)['status'], 'unchanged')
        self.assertEqual(self.invoke('--queue')['attention'], [current])
        self.invoke('--ack', NEW_APP, current['fingerprint'])

    def test_saved_stale_item_and_ack_are_reconciled_without_a_new_import(self):
        self.pending_new_case()
        job = self.job('03', 2, apps=(A, B, C, NEW_APP))
        self.add_public_handoff(job, NEW_APP)
        self.invoke('--job', job)
        old, = self.invoke('--queue')['attention']
        job, _ = self.verify_new_case()
        report = self.invoke('--report')

        # Model a latest report and stale acknowledgment written by the earlier CLI.
        report['pending'][NEW_APP] = old
        with sqlite3.connect(self.state) as connection:
            connection.execute('UPDATE review_runs SET report = ? WHERE sequence = (SELECT MAX(sequence) FROM review_runs)',
                               (json.dumps(report),))
            connection.execute('INSERT INTO review_acknowledgements VALUES (?)', (old['fingerprint'],))

        self.assertEqual(self.invoke('--job', job)['status'], 'unchanged')
        current, = self.invoke('--queue')['attention']
        self.assertEqual(current['reasons'], ['PublicClaim'])
        self.assertEqual(current['reviewState'], 'MicrosoftOwner')
        self.assertNotEqual(current['fingerprint'], old['fingerprint'])
        self.invoke('--ack', NEW_APP, old['fingerprint'], exit_code=2)
        self.invoke('--ack', NEW_APP, current['fingerprint'])
        self.assertEqual(self.invoke('--queue')['attention'], [])

    def test_changed_evidence_guidance_refreshes_pending_item(self):
        old = self.pending_new_case()
        job = self.job('03', 3, apps=(A, B, C, NEW_APP), audience='audience unknown')
        self.invoke('--job', job)
        current, = self.invoke('--queue')['attention']
        self.assertEqual(current['reasons'], old['reasons'])
        self.assertEqual(current['evidenceNeeded'], self.invoke('--report')['cases'][NEW_APP]['evidenceNeeded'])
        self.assertNotEqual(current['evidenceNeeded'], old['evidenceNeeded'])
        self.assertNotEqual(current['fingerprint'], old['fingerprint'])
        self.invoke('--ack', NEW_APP, old['fingerprint'], exit_code=2)

    def assert_correction_replaces_fingerprint(self, *, acknowledged):
        receipt = dict(self.record('Inconclusive', 'CreationRefusal'), appId=NEW_APP)
        audience = dict(self.record('Audience', 'DeclaredAudience', 'a'), appId=NEW_APP,
                        audience='AzureADMultipleOrgs')
        self.invoke('--job', self.job('02', 2, apps=(NEW_APP,), records=[receipt, audience]))
        report = self.invoke('--report')
        original_id = next(key for key, row in report['reviewedEvidence'].items()
                           if row['receiptId'] == receipt['receiptId'])
        old = self.invoke('--queue')['attention'][0]
        self.assertIn(original_id, old['activeEvidenceIds'])
        if acknowledged:
            self.invoke('--ack', NEW_APP, old['fingerprint'])
            self.assertEqual(self.invoke('--queue')['attention'], [])

        correction = dict(self.record('Inconclusive', 'OwnerUnavailable', 'f'), appId=NEW_APP,
                          observedOn='2026-11-03', supersedes=original_id)
        job = self.job('03', 2, apps=(NEW_APP,), records=[correction])
        self.invoke('--job', job)
        report = self.invoke('--report')
        replacement_id = next(key for key, row in report['reviewedEvidence'].items()
                              if row['receiptId'] == correction['receiptId'])
        queue = self.invoke('--queue')['attention']
        self.assertEqual(len(queue), 1)
        current = queue[0]
        self.assertEqual(current['reviewState'], old['reviewState'])
        self.assertEqual(current['declaredAudiences'], old['declaredAudiences'])
        self.assertCountEqual(current['activeEvidenceIds'],
                              (set(old['activeEvidenceIds']) - {original_id}) | {replacement_id})
        self.assertNotEqual(current['fingerprint'], old['fingerprint'])
        self.invoke('--ack', NEW_APP, old['fingerprint'], exit_code=2)
        self.assertEqual(self.invoke('--job', job)['status'], 'unchanged')
        no_op = self.job('04', 2, apps=(NEW_APP,), records=[correction])
        self.assertEqual(self.invoke('--job', no_op)['status'], 'unchanged')
        self.assertEqual(self.invoke('--queue')['attention'], queue)
        self.invoke('--ack', NEW_APP, current['fingerprint'])
        self.assertEqual(self.invoke('--queue')['attention'], [])

    def test_correction_replaces_pending_fingerprint_without_changing_verdict(self):
        self.assert_correction_replaces_fingerprint(acknowledged=False)

    def test_correction_reopens_acknowledged_fingerprint_without_changing_verdict(self):
        self.assert_correction_replaces_fingerprint(acknowledged=True)

    def test_exact_review_updates_and_persists_across_jobs(self):
        self.invoke('--job', self.first)
        refusal = self.record('Inconclusive', 'CreationRefusal')
        second = self.job('02', 2, records=[refusal])
        self.invoke('--job', second)
        self.assertEqual(self.invoke('--report')['cases'][A]['reviewState'], 'Unresolved')
        self.assertEqual(self.invoke('--queue')['attention'], [])
        managed = self.record('ManagedIdentity', 'ServicePrincipalType', 'f')
        third = self.job('03', 3, records=[managed])
        self.invoke('--job', third)
        report = self.invoke('--report')
        self.assertEqual(report['cases'][A]['reviewState'], 'ManagedIdentity')
        self.assertEqual(len(report['reviewedEvidence']), 2)
        self.assertEqual(report['changes'], [{'appId': A, 'reasons': ['ReviewState', 'ReviewedEvidence']}])
        self.assertEqual(self.invoke('--inbox', self.path), {'accepted': []})
        self.assertEqual(self.invoke('--report', '1')['cases'][A]['reviewState'], 'Unresolved')
        fingerprint = self.invoke('--queue')['attention'][0]['fingerprint']
        self.invoke('--ack', A, '0' * 64, exit_code=2)
        self.invoke('--ack', A, fingerprint)
        self.assertEqual(self.invoke('--queue')['attention'], [])

    def test_conflict_and_bad_evidence(self):
        self.invoke('--job', self.first)
        managed = self.record('ManagedIdentity', 'ServicePrincipalType')
        owner = self.record('MicrosoftOwner', 'SignInOwner', 'f')
        second = self.job('02', 2, records=[managed, owner])
        self.invoke('--job', second)
        report = self.invoke('--report')
        self.assertEqual(report['cases'][A]['reviewState'], 'Conflict')
        bad = self.job('03', 3, records=[self.record('MicrosoftOwner', 'CreationRefusal')])
        self.assertIn('Unsupported evidence source', self.invoke('--job', bad, exit_code=2))
        self.assertEqual(self.invoke('--report'), report)

    def test_stale_or_incomplete_job_cannot_advance_state(self):
        self.invoke('--job', self.first)
        before = self.invoke('--report')
        fork = self.job('02', 1, apps=(A, B))
        self.assertIn('same timestamp', self.invoke('--job', fork, exit_code=2))
        second = self.job('03', 2)
        capture = self.captures / 'resources.json'
        content = capture.read_bytes()
        capture.write_bytes(b'[]')
        self.assertIn('pinned SHA-256', self.invoke('--job', second, exit_code=2))
        self.assertEqual(self.invoke('--report'), before)
        capture.write_bytes(content)
        self.invoke('--job', second)
        self.assertEqual(self.invoke('--report')['changes'], [])

    def test_new_catalog_capture_membership_changes_review_queue(self):
        self.invoke('--job', self.first)
        commit = self.catalog(public_ids=(C,))
        self.invoke('--job', self.job('02', 2, catalog=commit))
        report = self.invoke('--report')
        self.assertEqual(report['catalogCommit'], commit)
        self.assertEqual(report['changes'], [{'appId': app, 'reasons': ['PublicMembership']} for app in (C, A)])
        self.assertIn('must descend', self.invoke('--job', self.job('03', 3), exit_code=2))

    def test_matching_capture_count_with_different_ids_is_rejected(self):
        self.invoke('--job', self.first)
        wrong = self.catalog(public_ids=(C,), claim_ids=(A,))
        manifest = self.job('02', 2, catalog=wrong)
        self.assertIn('capture membership disagrees', self.invoke('--job', manifest, exit_code=2))
        self.assertEqual(self.invoke('--report')['catalogCommit'], self.base)

    def test_inbox_reports_committed_run_when_later_job_fails(self):
        self.job('03', 3)
        invalid = self.path / '02.job.json'
        invalid.write_text('{')

        partial = self.run_cli('--inbox', self.path)
        self.assertEqual(partial.returncode, 2)
        self.assertIn(f'Review failed for inbox job {str(invalid)!r}:', partial.stderr)
        self.assertIn('line 1 column 2', partial.stderr)
        self.assertIn('move this manifest out of the inbox, then retry', partial.stderr)
        accepted = json.loads(partial.stdout)['accepted']
        self.assertEqual([(item['status'], item['run']) for item in accepted], [('reviewed', 1)])
        run = accepted[0]['run']
        report = self.invoke('--report', run)
        self.assertEqual(report['snapshotSha256'], json.loads(self.first.read_text())['snapshot']['sha256'])
        self.assertEqual(self.invoke('--report'), report)

        self.assertTrue(invalid.is_file())
        self.assertTrue((self.path / '03.job.json').is_file())
        retry = self.run_cli('--inbox', self.path)
        self.assertEqual(retry.returncode, 2)
        self.assertEqual(retry.stdout, '')
        self.assertEqual(retry.stderr, partial.stderr)
        self.assertEqual(self.invoke('--job', self.first), {'status': 'unchanged', 'run': run, 'changes': 0})
        self.invoke('--report', run + 1, exit_code=2)
        with sqlite3.connect(self.state) as connection:
            self.assertEqual(connection.execute('SELECT digest, sequence FROM accepted_jobs').fetchall(),
                             [(hashlib.sha256(self.first.read_bytes()).hexdigest(), run)])

        invalid.rename(self.path / '02.job.held')
        self.assertEqual([item['run'] for item in self.invoke('--inbox', self.path)['accepted']], [run + 1])
        self.assertEqual(self.invoke('--report', run), report)
        self.assertEqual(self.invoke('--inbox', self.path), {'accepted': []})

    def test_concurrent_inbox_invocations_accept_one_generation(self):
        args = [sys.executable, '-B', str(self.tool), '--state', str(self.state), '--repo', str(self.repo),
                '--inbox', str(self.path)]
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as first:
            second = subprocess.run(args, capture_output=True, text=True, timeout=15)
            stdout, stderr = first.communicate(timeout=15)
            self.assertEqual(first.returncode, 0, stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        outputs = [json.loads(output)['accepted'] for output in (stdout, second.stdout)]
        self.assertEqual(sorted(map(len, outputs)), [0, 1])
        self.invoke('--report', '2', exit_code=2)

    def test_signature_must_match_reviewed_bytes(self):
        managed = self.record('ManagedIdentity', 'ServicePrincipalType')
        job_path = self.job('02', 2, records=[managed])
        job = json.loads(job_path.read_bytes())
        receipt = self.path / job['reviewed']['file']
        content = json.loads(receipt.read_bytes())
        content['records'][0]['receiptSha256'] = '0' * 64
        job['reviewed'] = write_json(receipt, content)
        write_json(job_path, job)
        self.invoke('--job', self.first)
        self.assertIn('signature verification failed', self.invoke('--job', job_path, exit_code=2))
        self.assertEqual(self.invoke('--queue')['attention'], [])

    def test_correction_and_audience_invalidate_stale_acknowledgement(self):
        managed = self.record('ManagedIdentity', 'ServicePrincipalType')
        self.invoke('--job', self.job('02', 2, records=[managed]))
        report = self.invoke('--report')
        old = self.invoke('--queue')['attention'][0]
        evidence_id = report['cases'][A]['reviewedEvidenceIds'][0]
        correction = dict(self.record('Inconclusive', 'OwnerUnavailable', 'f'),
                          observedOn='2026-11-03', supersedes=evidence_id)
        audience = dict(self.record('Audience', 'DeclaredAudience', 'a'), audience='AzureADMultipleOrgs')
        self.invoke('--job', self.job('03', 3, records=[correction, audience]))
        current = self.invoke('--queue')['attention'][0]
        self.assertEqual(current['reviewState'], 'Unresolved')
        self.assertEqual(current['declaredAudiences'], ['AzureADMultipleOrgs'])
        self.assertEqual(current['reasons'], ['ReviewState', 'DeclaredAudience'])
        self.invoke('--ack', A, old['fingerprint'], exit_code=2)
        self.invoke('--ack', A, current['fingerprint'])
        self.assertEqual(self.invoke('--queue')['attention'], [])

    def add_public_handoff(self, job_path, app, *, claim_digests=False):
        def claim_digest(claims):
            strings = sorted(json.dumps(claim, sort_keys=True, separators=(',', ':')) for claim in claims)
            return hashlib.sha256(json.dumps(strings, separators=(',', ':')).encode()).hexdigest() if strings else None

        report = self.invoke('--report')
        baseline = report['captures']['resources']
        before = [{'Location': 'resources'}] if app == A else []
        after = [{'Location': 'resources', 'Name': 'updated'}]
        if claim_digests:
            after.append({'Location': 'resources', 'Name': 'earlier'})
        key = hashlib.sha256(json.dumps(['resources', before, after], sort_keys=True,
                                        separators=(',', ':')).encode()).hexdigest()
        evidence = {'source': 'resources', 'url': 'resources', 'previousClaims': before, 'currentClaims': after,
                    'evidenceId': key, 'previousRevision': baseline['revision'],
                    'previousCaptureSha256': baseline['sha256'], 'revision': 'b' * 40, 'captureSha256': 'e' * 64}
        compared = {'status': 'Compared', 'revision': 'b' * 40, 'verifiedCaptureSha256': 'e' * 64,
                    'provenanceChanges': []}
        additions = []
        if report['cases'].get(app, {}).get('catalogDisposition') is None:
            additions.append({'appId': app, 'sources': ['resources'], 'disposition': 'Pending'})
            if claim_digests:
                additions[0]['currentClaimsSha256'] = {'resources': claim_digest(after)}
        else:
            compared['provenanceChanges'].append({
                'appId': app, 'previousClaimsSha256': claim_digest(before), 'currentClaimsSha256': claim_digest(after),
            })
        handoff = {'format': 'TokenForgePublicCatalogDelta', 'schemaVersion': 1, 'baselineCommit': self.base,
                   'complete': True, 'sources': {'roadtools': {'status': 'Unchanged'},
                                                 'microsoftApps': {'status': 'Unchanged'},
                                                 'resources': compared},
                   'newApplications': additions,
                   'review': {'coverageGaps': {}, 'reviewItemCount': 1, 'reviewItems': [
                        {'appId': app, 'disposition': 'Pending', 'evidence': [evidence]}
                   ], 'nextState': {'cases': {app: {'evidenceIds': [key]}}}}}
        job = json.loads(job_path.read_bytes())
        job['publicHandoff'] = write_json(self.path / 'handoff.json', handoff)
        write_json(job_path, job)
        return key

    def test_public_only_handoff_creates_persistent_case_without_provisioning(self):
        self.invoke('--job', self.first)
        path = self.job('02', 2)
        key = self.add_public_handoff(path, NEW_APP, claim_digests=True)
        run = self.invoke('--job', path)['run']
        item, = self.invoke('--queue')['attention']
        self.assertEqual((item['appId'], item['publicEvidenceIds']), (NEW_APP, [key]))
        self.assertIn('PublicClaim', item['reasons'])
        self.assertEqual(self.invoke('--report', run, '--public-fallback-limit', 3)['appIds'], [])
        self.invoke('--job', self.job('03', 3))
        case = self.invoke('--report')['cases'][NEW_APP]
        self.assertEqual((case['source'], case['reviewState']), ('public', 'Unresolved'))
        self.assertEqual(case['publicEvidenceIds'], [key])
        self.assertNotIn('provisioning', str(case['evidenceNeeded']))
        self.invoke('--job', self.job('04', 4, apps=(NEW_APP,), sources={NEW_APP: 'sign-in'}))
        self.assertEqual(self.invoke('--report')['cases'][NEW_APP]['source'], 'sign-in')

    def test_public_handoff_reopens_without_resolving_ownership(self):
        self.invoke('--job', self.first)
        job_path = self.job('02', 2)
        self.add_public_handoff(job_path, A)
        self.assertEqual(self.invoke('--job', job_path)['attention'], 1)
        item = self.invoke('--queue')['attention'][0]
        self.assertEqual(item['reviewState'], 'Unresolved')
        self.assertEqual(item['reasons'], ['PublicClaim'])
        self.invoke('--ack', A, item['fingerprint'])
        self.assertEqual(self.invoke('--job', job_path)['status'], 'unchanged')
        self.assertEqual(self.invoke('--queue')['attention'], [])

    def test_public_handoff_new_application_accepts_canonical_claim_digest(self):
        self.invoke('--job', self.job('02', 2, apps=(NEW_APP,)))
        path = self.job('03', 3, apps=(NEW_APP,))
        evidence_id = self.add_public_handoff(path, NEW_APP, claim_digests=True)
        self.assertEqual(self.invoke('--job', path)['attention'], 1)
        item, = self.invoke('--queue')['attention']
        self.assertEqual((item['appId'], item['publicEvidenceIds']), (NEW_APP, [evidence_id]))

    def test_public_handoff_new_application_rejects_inconsistent_claim_digests(self):
        self.invoke('--job', self.job('02', 2, apps=(NEW_APP,)))
        before = self.invoke('--report')
        path = self.job('03', 3, apps=(NEW_APP,))
        self.add_public_handoff(path, NEW_APP, claim_digests=True)
        job = json.loads(path.read_bytes())
        receipt_path = self.path / job['publicHandoff']['file']
        handoff = json.loads(receipt_path.read_bytes())
        addition, = handoff['newApplications']
        correct = addition['currentClaimsSha256']['resources']
        for claim_digests in (None, {}, {'resources': None}, {'resources': 'A' * 64},
                              {'roadtools': correct}, {'resources': correct, 'roadtools': correct},
                              {'resources': '0' * 64}):
            with self.subTest(claim_digests=claim_digests):
                addition['currentClaimsSha256'] = claim_digests
                job['publicHandoff'] = write_json(receipt_path, handoff)
                write_json(path, job)
                self.assertIn('currentClaimsSha256', self.invoke('--job', path, exit_code=2))
                self.assertEqual(self.invoke('--report'), before)
                self.assertEqual(self.invoke('--queue')['attention'], [])

        handoff['newApplications'].append({
            'appId': NEW_APP, 'sources': ['resources'], 'disposition': 'Pending',
        })
        job['publicHandoff'] = write_json(receipt_path, handoff)
        write_json(path, job)
        self.assertIn('Duplicate new application source', self.invoke('--job', path, exit_code=2))
        self.assertEqual(self.invoke('--report'), before)

    def test_legacy_public_handoff_rejects_transposition_between_nearby_app_ids(self):
        nearby = NEW_APP[:-1] + 'b'
        apps = (NEW_APP, nearby)
        self.invoke('--job', self.job('02', 2, apps=apps))
        before = self.invoke('--report')
        path = self.job('03', 3, apps=apps)
        evidence_id = self.add_public_handoff(path, NEW_APP)
        job = json.loads(path.read_bytes())
        receipt_path = self.path / job['publicHandoff']['file']
        original = json.loads(receipt_path.read_bytes())
        transposed = json.loads(receipt_path.read_bytes())
        review = transposed['review']
        review['reviewItems'][0]['appId'] = nearby
        review['nextState']['cases'][nearby] = review['nextState']['cases'].pop(NEW_APP)
        job['publicHandoff'] = write_json(receipt_path, transposed)
        write_json(path, job)

        self.assertIn('exact AppId', self.invoke('--job', path, exit_code=2))
        self.assertEqual(self.invoke('--report'), before)
        self.assertEqual(self.invoke('--queue')['attention'], [])

        job['publicHandoff'] = write_json(receipt_path, original)
        write_json(path, job)
        self.assertEqual(self.invoke('--job', path)['attention'], 1)
        item, = self.invoke('--queue')['attention']
        self.assertEqual((item['appId'], item['publicEvidenceIds']), (NEW_APP, [evidence_id]))
        self.assertEqual(self.invoke('--report')['cases'][nearby]['publicEvidenceIds'], [])
        self.invoke('--ack', NEW_APP, item['fingerprint'])
        replay = self.job('04', 4, apps=apps)
        self.add_public_handoff(replay, NEW_APP)
        self.assertEqual(self.invoke('--job', replay)['attention'], 0)
        self.assertEqual(self.invoke('--queue')['attention'], [])


if __name__ == '__main__':
    unittest.main()
