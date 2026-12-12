"""Exercise the private, portable catalog review lifecycle through the CLI."""

import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest


FILES = Path(__file__).resolve().parents[1]
FIXTURE = runpy.run_path(str(FILES / 'tests/ObservedClientAudit.test.py'))
APP = FIXTURE['CLIENT']
SCRIPT = FILES / 'scripts/Run-TokenForgeCatalogReview.py'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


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

    def run_command(self, *arguments, ok=True):
        process = subprocess.run([sys.executable, '-B', SCRIPT, *arguments],
                                 cwd=self.repo, capture_output=True, timeout=25)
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
        new = self.readback('2026-12-12', 'AzureADandPersonalMicrosoftAccount', [])
        refreshed = self.prepare('refreshed', self.plan(new), next_round)
        reopened = self.case(refreshed[0], 'SignInAudience')
        self.assertEqual(reopened['state'], 'open')
        self.assertNotEqual(reopened['evidenceSha256'], audited['evidenceSha256'])
        self.assertEqual(reopened['history'], carried['history'])
        self.assertEqual(self.case(refreshed[0], 'IdentifierUris')['state'], 'cleared')

        stale = self.decision(refreshed[1]['bundleSha256'], audited)
        rejected, _ = self.review(refreshed, 'rejected', stale, ok=False)
        self.assertFalse(rejected.exists())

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
