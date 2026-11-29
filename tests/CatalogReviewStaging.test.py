"""Exercise signed review, deterministic Git staging, publication review, and native reads."""

import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

FIXTURE = runpy.run_path(str(Path(__file__).with_name('AppIdBatchReview.test.py')))
ROOT, A, B, C, NEW = (FIXTURE[key] for key in ('ROOT', 'A', 'B', 'C', 'NEW_APP'))
write_json = FIXTURE['write_json']
SCRIPTS = ROOT / 'scripts'
FILES = ('applications.json', 'applications.non-verified.json', 'applications.verified-evidence.json')
THIRD_PARTY, MANAGED, INCONCLUSIVE, CONFLICT, UNRESOLVED, AUDIENCE_CONFLICT = (
    f'10000000-0000-4000-8000-{n:012d}' for n in range(6))
AUDIENCE = 'AzureADMultipleOrgs'
NATIVE = os.environ.get('TOKENFORGE_TEST_NATIVE')


class CatalogReviewStaging(unittest.TestCase):
    ReviewFixture = FIXTURE['AppIdBatchReview']
    git = ReviewFixture.git
    job = ReviewFixture.job
    invoke = ReviewFixture.invoke

    def setUp(self):
        self.ReviewFixture.setUp(self)
        self.records = [
            self.evidence(NEW, 'MicrosoftOwner', 'AuthoritativeMicrosoftRecord', 'a'),
            self.evidence(A, 'MicrosoftOwner', 'SignInOwner', 'b'),
            self.evidence(B, 'Audience', 'DeclaredAudience', 'c', audience=AUDIENCE),
            self.evidence(C, 'Audience', 'DeclaredAudience', 'd', audience=AUDIENCE),
            self.evidence(THIRD_PARTY, 'NonMicrosoftOwner', 'ServicePrincipalOwner', 'e'),
            self.evidence(MANAGED, 'ManagedIdentity', 'ServicePrincipalType', 'f'),
            self.evidence(INCONCLUSIVE, 'Inconclusive', 'CreationRefusal', '1'),
            self.evidence(CONFLICT, 'MicrosoftOwner', 'SignInOwner', '2'),
            self.evidence(CONFLICT, 'NonMicrosoftOwner', 'ServicePrincipalOwner', '3'),
            self.evidence(AUDIENCE_CONFLICT, 'MicrosoftOwner', 'ServicePrincipalOwner', '4'),
            self.evidence(AUDIENCE_CONFLICT, 'Audience', 'DeclaredAudience', '5', audience=AUDIENCE),
            self.evidence(AUDIENCE_CONFLICT, 'Audience', 'DeclaredAudience', '6', audience='AzureADMyOrg'),
        ]
        self.apps = (A, B, C, NEW, THIRD_PARTY, MANAGED, INCONCLUSIVE, CONFLICT, UNRESOLVED, AUDIENCE_CONFLICT)
        self.invoke('--job', self.job('02', 2, apps=self.apps, records=self.records))

    def catalog(self):
        self.ReviewFixture.catalog(self)
        time = '2026-11-01T00:00:00Z'
        verified, excluded, ledger = [json.loads((self.repo / path).read_bytes()) for path in FILES]
        verified.update(CreatedAt=time, UpdatedAt=time, Runs=[], Origins={})
        excluded.update(UpdatedAt=time, Baseline={'Commit': 'a' * 40},
                        Summary={'verifiedIds': 1, 'totalIds': 3, 'Pending': 1, 'CouldntAdd': 1,
                                 'currentUpstreamIds': 1})
        rows = verified['Applications'] | {app: row['CatalogRecord'] for app, row in excluded['Applications'].items()}
        for app, record in rows.items():
            record.update(AppId=app, FirstSeenAt=time, LastSeenAt=time)
            discovery = record['Records']['Discovery///']
            attrs = discovery['Attributes']
            attrs.update(AppId=app, Name='Fixture ' + app, Ownership='Unverified', OwnerTenantId=None,
                         Grants=[], IdentifierUris=[], MetadataConflicts=[])
            discovery.update(Kind='Discovery', FirstSeenAt=time, LastSeenAt=time,
                             CurrentVersionFirstSeenAt=time, PresentInLatestRun=True, PreviousVersions=[],
                             TenantFingerprint=None, PrincipalFingerprint=None, ResourceId=None,
                             Sources=[], ContentSha256='a' * 64)
        rows[B]['Records']['Discovery///']['Attributes']['Ownership'] = 'PublishedMicrosoftOwner'
        ledger['Applications'][B].update(EvidenceSource='Fixture exact lookup', ObservedAtUtc='2026-11-01',
                                         OwnerOutsideTargetTenant=True, GraphErrorCode=None,
                                         ServicePrincipalType='Application')
        for path, doc in zip(FILES, (verified, excluded, ledger)):
            write_json(self.repo / path, doc)
        (self.repo / 'unrelated').mkdir()
        (self.repo / 'unrelated' / 'README').write_text('Unchanged tree entry\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'Production-shaped catalog fixture')
        return self.git('rev-parse', 'HEAD')

    def evidence(self, app, outcome, source, ref, **fields):
        return dict(self.ReviewFixture.record(self, outcome, source, ref), appId=app, **fields)

    def stage(self, *options, parent=None, error=None):
        process = subprocess.run([sys.executable, '-B', SCRIPTS / 'Stage-TokenForgePublicCatalogUpdate.py',
                                  '--repo', self.repo, '--state', self.state,
                                  '--expected-parent', parent or self.base, *options], capture_output=True)
        if error:
            self.assertEqual(process.returncode, 2, process.stderr.decode())
            self.assertIn(error, process.stderr.decode())
            self.assertEqual(process.stdout, b'')
        else:
            self.assertEqual(process.returncode, 0, process.stderr.decode())
            return json.loads(process.stdout) if process.stdout else None

    def snapshot(self, revision):
        return {path: json.loads(self.git('show', f'{revision}:{path}')) for path in FILES}

    def test_end_to_end_and_repository_integrity(self):
        (self.repo / FILES[0]).write_text('dirty catalog working copy')
        (self.repo / 'staged.txt').write_text('index entry')
        self.git('add', 'staged.txt')
        before = (self.git('status', '--porcelain=v1'), self.git('show-ref'), self.git('rev-parse', 'HEAD'),
                  (self.repo / '.git/index').read_bytes(), self.state.read_bytes())
        result = self.stage('--all-eligible')
        self.assertEqual(result, self.stage('--all-eligible', '--run', '1'))
        candidate = result['candidate']
        self.assertEqual(result['expectedParent'], self.base)
        self.assertEqual(result['stagedAppIds'], sorted([A, B, C, NEW]))
        self.assertEqual(set(result['skipped']), set(self.apps) - {A, B, C, NEW})
        self.assertEqual(self.git('rev-list', '--parents', '-n', '1', candidate), candidate + ' ' + self.base)
        self.assertEqual(before, (self.git('status', '--porcelain=v1'), self.git('show-ref'),
                                  self.git('rev-parse', 'HEAD'), (self.repo / '.git/index').read_bytes(),
                                  self.state.read_bytes()))
        self.assertEqual((self.repo / FILES[0]).read_text(), 'dirty catalog working copy')
        self.assertEqual((self.repo / 'staged.txt').read_text(), 'index entry')
        receipt = subprocess.check_output([sys.executable, '-B', SCRIPTS / 'Publish-TokenForgePublicCatalog.py',
                                           '--repo', self.repo, '--expected-parent', self.base,
                                           '--candidate', candidate])
        self.assertEqual(hashlib.sha256(receipt).hexdigest(), result['reviewSha256'])
        changes = json.loads(receipt)['changes']
        self.assertEqual({path: set(change['applications']) for path, change in changes.items()},
                         dict(zip(FILES, ({A, NEW}, {A, C}, {A, B, NEW}))))
        self.assertTrue(changes[FILES[1]]['applications'][A]['removed'])
        proposed, previous = self.snapshot(candidate), self.snapshot(self.base)
        verified, excluded, ledger = [proposed[path]['Applications'] for path in FILES]
        self.assertEqual(set(verified), set(ledger))
        self.assertFalse(set(verified) & set(excluded))
        self.assertEqual(set(verified), {A, B, NEW})
        self.assertEqual(set(excluded), {C})
        self.assertEqual(proposed[FILES[1]]['Summary']['verifiedIds'], 3)
        self.assertEqual(proposed[FILES[1]]['Summary']['totalIds'], 4)
        self.assertEqual(proposed[FILES[1]]['Summary']['Pending'], 0)
        self.assertEqual(proposed[FILES[1]]['Upstream'], previous[FILES[1]]['Upstream'])
        self.assertEqual(verified[B], previous[FILES[0]]['Applications'][B])
        self.assertEqual(excluded[C]['CatalogRecord'], previous[FILES[1]]['Applications'][C]['CatalogRecord'])
        report = self.invoke('--report')
        for app, row, prior in (
                (B, ledger[B], previous[FILES[2]]['Applications'][B]),
                (C, excluded[C]['Evidence'], previous[FILES[1]]['Applications'][C]['Evidence'])):
            self.assertEqual(row, dict(prior, SignInAudience=AUDIENCE,
                                       AudienceReviewedEvidenceIds=report['cases'][app]['activeEvidenceIds']))
        self.assertEqual(excluded[C]['Disposition'], 'CouldntAdd')
        promoted = verified[A]['Records']['Discovery///']
        original = previous[FILES[1]]['Applications'][A]['CatalogRecord']['Records']['Discovery///']
        self.assertEqual(promoted['Attributes'], dict(original['Attributes'], Ownership='VerifiedMicrosoftOwner'))
        self.assertEqual(promoted['PreviousVersions'][0]['ContentSha256'], original['ContentSha256'])
        self.assertEqual(ledger[A]['ReviewedEvidenceIds'], report['cases'][A]['activeEvidenceIds'])
        self.assertEqual(ledger[NEW]['ReviewedEvidenceIds'], report['cases'][NEW]['activeEvidenceIds'])
        attrs = verified[NEW]['Records']['Discovery///']['Attributes']
        self.assertFalse({'Name', 'OwnerTenantId', 'Grants'} & attrs.keys())

    def test_ineligible_selections_and_parent_mismatch(self):
        refs = self.git('show-ref')
        for app, reason in [(THIRD_PARTY, 'NonMicrosoftOwner'), (MANAGED, 'ManagedIdentity'),
                            (INCONCLUSIVE, 'Inconclusive'), (CONFLICT, 'Conflict'),
                            (UNRESOLVED, 'Unresolved'), (AUDIENCE_CONFLICT, 'Conflicting DeclaredAudience')]:
            with self.subTest(app=app):
                self.stage('--app-id', A, '--app-id', app, error=reason)
        self.stage('--all-eligible', parent=self.git('rev-parse', 'HEAD^'), error='catalogCommit does not match')
        self.stage('--all-eligible', '--run', '99', error='Review report is unavailable')
        self.assertEqual(self.git('show-ref'), refs)

    def test_already_matching_findings_and_file_output(self):
        output = self.path / 'staging.json'
        self.stage('--app-id', B.upper(), '--app-id', B, '--output-review', output,
                   '--commit-message', 'Review fixture')
        result = json.loads(output.read_bytes())
        self.assertEqual(result['stagedAppIds'], [B])
        self.assertEqual(self.git('show', '-s', '--format=%s', result['candidate']), 'Review fixture')
        self.assertEqual(set(self.git('diff-tree', '--no-commit-id', '--name-only', '-r',
                                     result['candidate']).splitlines()), {FILES[2]})
        self.invoke('--job', self.job('03', 3, apps=(B,), catalog=result['candidate']))
        self.stage('--app-id', B, parent=result['candidate'], error='No semantic catalog changes')

    @unittest.skipUnless(NATIVE, 'Set TOKENFORGE_TEST_NATIVE to verify Linux native catalog reads')
    def test_native_get_and_search_read_staged_provenance(self):
        candidate = self.stage('--all-eligible')['candidate']
        snapshot = self.path / 'snapshot'
        snapshot.mkdir()
        for path in FILES:
            (snapshot / path).write_text(self.git('show', f'{candidate}:{path}'))
        ledger = json.loads((snapshot / FILES[2]).read_bytes())['Applications']
        for operation in ('get', 'search'):
            with self.subTest(operation=operation):
                result = json.loads(subprocess.check_output([
                    NATIVE, 'catalog', operation, '--snapshot', snapshot, '--revision', candidate, '--id', NEW]))
                self.assertEqual(result['CatalogRevision'], candidate)
                row, = result['Applications']
                self.assertEqual((row['AppId'], row['Partition']), (NEW, 'Verified'))
                self.assertEqual(row['VerificationEvidence'], ledger[NEW])
                self.assertEqual(row['VerificationEvidence']['EvidenceSource'], 'AuthoritativeMicrosoftRecord')


if __name__ == '__main__':
    unittest.main()
