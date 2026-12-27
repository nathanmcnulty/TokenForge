"""Exercise the publication gate against a disposable local Git remote."""

from contextlib import contextmanager
import hashlib
import importlib.util
from io import StringIO
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location('publisher', SCRIPTS / 'Publish-TokenForgePublicCatalog.py')
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)
auto_spec = importlib.util.spec_from_file_location('auto_publisher', SCRIPTS / 'Invoke-TokenForgeLabCatalogPublication.py')
auto_publisher = importlib.util.module_from_spec(auto_spec)
auto_spec.loader.exec_module(auto_publisher)

APP_ID = '00000001-0000-0000-c000-000000000000'
OTHER_APP_ID = '00000002-0000-0000-c000-000000000000'
NATIVE = os.environ.get('TOKENFORGE_TEST_NATIVE')


def application(app_id=APP_ID):
    return {'AppId': app_id, 'Records': {'Discovery///': {'Attributes': {}}}}


def excluded(app_id=APP_ID, disposition='Pending'):
    return {'CatalogRecord': application(app_id), 'Disposition': disposition}


def pending(app_id):
    when = '2026-01-05T00:00:00Z'
    claim = dict(Name='Fixture', SourceName='Fixture', Location='https://example.test/source', Evidence='Fixture')
    row = excluded(app_id)
    row['Evidence'] = dict(EvidenceSource='Fixture', ObservedAtUtc=when)
    record = row['CatalogRecord']
    record['LastSeenAt'] = when
    record['Records']['Discovery///'].update(
        Kind='Discovery', LastSeenAt=when, CurrentVersionFirstSeenAt=when, PreviousVersions=[],
        Attributes={'SourceClaims': [claim]}, Sources=['Fixture'], ContentSha256='c'*64)
    return row


@contextmanager
def interrupted_push():
    # Fail at transport, after the real gate and durable dispatch intent.
    run = subprocess.run
    push = Mock(side_effect=OSError)

    def dispatch(command, **kwargs):
        if 'push' in command:
            return push(command)
        return run(command, **kwargs)

    with patch.object(subprocess, 'run', side_effect=dispatch):
        yield push


class LegacyEmptyReview(unittest.TestCase):
    """Only synthetic files. No repository, signing key or live worker is needed."""

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, {k: v for k, v in os.environ.items()
                                                 if not k.startswith('GIT_')}, clear=True))
        self.state = root / 'state'
        self.journal = root / 'journal'
        self.run_dir = self.state / '20260101T000000Z-empty'
        for directory in (self.state, self.journal, self.run_dir):
            directory.mkdir(mode=0o700)
        self.config = root / 'config.json'
        self.write(self.config, {
            'tenantId': APP_ID, 'clientId': OTHER_APP_ID, 'principalName': 'fixture@example.test',
            'redirectUri': 'https://login.microsoftonline.com/common/oauth2/nativeclient',
            'modulePath': '/unused', 'portalModulePath': '/unused', 'dependencyLockPath': '/unused',
            'passkeyPath': '/unused', 'issueNodeId': 'fixture', 'issuer': 'fixture'})
        self.args = SimpleNamespace(repo=root / 'unused', config=self.config, state=self.state, journal=self.journal,
                                    resolve_legacy_empty=self.run_dir.name, note='Private fixture decision')
        self.audit = self.state / f'.legacy-empty-review-{self.run_dir.name}.json'
        self.issue = self.run_dir / 'issue.json'
        self.readback = self.run_dir / 'readback.json'
        self.draft = self.run_dir / 'reviewed-draft.json'
        self.write(self.issue, {'issue': {
            'number': 151, 'html_url': 'https://github.com/nathanmcnulty/TokenForge/issues/151',
            'node_id': 'fixture', 'updated_at': '2026-01-01T00:00:00Z',
            'body': '<!-- tokenforge-signin-review:v3 -->\n'
                    f'- `{APP_ID}` | sign-in | audience unknown | publisher unknown'}})
        self.write(self.readback, {'checkedAt': '2026-01-01T00:00:01+00:00', 'catalogCommit': 'a' * 40,
                                   'issue': 151, 'rows': [], 'failure': 'LookupFailed'})
        self.write(self.draft, {'format': 'TokenForgeReviewedAppIdEvidence', 'schemaVersion': 1,
                                'issue': 151, 'issuer': 'fixture', 'records': []})
        self.pin()
        self.enterContext(patch.object(subprocess, 'Popen', side_effect=AssertionError))
        self.enterContext(patch.object(auto_publisher.lab, 'read_queue', side_effect=AssertionError))
        self.tip = self.enterContext(patch.object(auto_publisher.publisher, 'remote_tip', return_value='a' * 40))

    @staticmethod
    def write(path, document):
        auto_publisher.lab.write_json(path, document, replace=True)

    def pin(self):
        self.args.readback_sha256 = hashlib.sha256(self.readback.read_bytes()).hexdigest()
        self.args.issue_sha256 = hashlib.sha256(self.issue.read_bytes()).hexdigest()
        self.args.draft_sha256 = hashlib.sha256(self.draft.read_bytes()).hexdigest()

    def flags(self):
        return ['--resolve-legacy-empty', self.run_dir.name, '--readback-sha256', self.args.readback_sha256,
                '--issue-sha256', self.args.issue_sha256, '--draft-sha256', self.args.draft_sha256,
                '--note', self.args.note]

    def invoke(self, flags, code=0):
        options = ['--repo', str(self.args.repo), '--config', str(self.config), '--state', str(self.state),
                   '--journal', str(self.journal)]
        with (patch.object(sys, 'argv', ['publisher', *options, *flags]), patch.object(os, 'umask'),
              patch.object(sys, 'stdout', StringIO()) as out, patch.object(sys, 'stderr', StringIO()) as err):
            if code:
                with self.assertRaises(SystemExit) as result:
                    auto_publisher.main()
                self.assertEqual(result.exception.code, code)
            else:
                auto_publisher.main()
        for private in (self.args.note, str(self.state), APP_ID):
            self.assertNotIn(private, out.getvalue() + err.getvalue())
        return json.loads(out.getvalue()) if out.getvalue() else {}

    def test_offline_acknowledgement_retry_and_preflight(self):
        def snapshot(directory):
            return {p: (p.read_bytes(), p.stat().st_mtime_ns, p.stat().st_ino)
                    for p in directory.rglob('*') if p.is_file()}

        before = snapshot(self.run_dir)
        report = self.invoke(['--preflight'], 2)
        self.assertEqual(report['runs'], [{'run': self.run_dir.name, 'reason': 'UnboundPartial'}])
        self.tip.reset_mock()
        result = self.invoke(self.flags())
        self.assertEqual(result['status'], 'Acknowledged')
        audit = json.loads(self.audit.read_bytes())
        self.assertEqual(audit['note'], self.args.note)
        self.assertEqual(audit['pins'], {p.name: hashlib.sha256(raw).hexdigest() for p, (raw, _, _) in before.items()})
        self.assertEqual(self.audit.stat().st_mode & 0o777, 0o600)
        after = snapshot(self.state)
        self.assertEqual(self.invoke(self.flags()), dict(result, status='AlreadyAcknowledged'))
        self.invoke(self.flags()[:-1] + ['another reason'], 1)
        self.tip.assert_not_called()
        report = self.invoke(['--preflight'])
        self.assertEqual(report['status'], 'Clear')
        self.assertEqual(report['runs'] + report['partialRuns'], [])
        self.assertEqual(report['acknowledgedRuns'], [{'run': self.run_dir.name, 'reviewedAt': audit['reviewedAt']}])
        self.assertEqual(before, snapshot(self.run_dir))
        self.assertEqual(after, snapshot(self.state))
        self.assertFalse(list(self.journal.iterdir()))
        base = SimpleNamespace(commit='a' * 40)
        evidence = auto_publisher.collect_evidence(self.state, auto_publisher.lab.load_config(self.config),
                                                    base, {APP_ID}, datetime.now(timezone.utc))
        self.assertEqual(evidence, ({}, {}, {}, {}))

    def test_review_is_scoped_and_cannot_hide_independent_blockers(self):
        self.invoke(self.flags())
        other = self.state / '20260101T000000Z-other'
        other.mkdir(mode=0o700)
        for path in self.run_dir.iterdir():
            self.write(other / path.name, json.loads(path.read_bytes()))
        self.tip.side_effect = OSError
        report = self.invoke(['--preflight'], 2)
        self.assertEqual(report['reason'], 'RemoteTipUnavailable')
        self.assertEqual(report['runs'], [{'run': other.name, 'reason': 'UnboundPartial'}])
        self.assertEqual(report['acknowledgedRuns'][0]['run'], self.run_dir.name)
        copy = self.state / f'.legacy-empty-review-{other.name}.json'
        self.write(copy, json.loads(self.audit.read_bytes()))
        self.assertEqual(self.invoke(['--preflight'], 2)['runs'],
                         [{'run': other.name, 'reason': 'InvalidLegacyEmptyReview'}])

    def test_changed_run_cannot_be_reacknowledged_or_downgraded_to_bound_partial(self):
        self.invoke(self.flags())
        audit = self.audit.read_bytes()
        self.issue.write_bytes(self.issue.read_bytes() + b' ')
        self.pin()
        self.invoke(self.flags(), 1)
        self.write(self.readback, dict(json.loads(self.readback.read_bytes()), selectedAppIds=[APP_ID],
                                       completedCount=0, issueSha256=self.args.issue_sha256))
        self.pin()
        self.invoke(self.flags(), 1)
        report = self.invoke(['--preflight'], 2)
        self.assertEqual(report['runs'], [{'run': self.run_dir.name, 'reason': 'InvalidLegacyEmptyReview'}])
        self.assertEqual(report['acknowledgedRuns'] + report['partialRuns'], [])
        self.assertEqual(self.audit.read_bytes(), audit)

    def test_cli_requires_explicit_mode_note_and_exact_pins(self):
        flags = self.flags()
        for invalid in (flags[2:], flags[:-2], flags[:-1] + [' '], flags[:-1] + ['x' * 1001],
                        flags[:2] + flags[4:], flags[:3] + ['abc'] + flags[4:], flags + ['--preflight'],
                        flags + ['--publish'], flags + ['--resolution', 'confirmed'],
                        flags + ['--resolve-reconciliation', 'review-fixture']):
            self.invoke(invalid, 2)
        for index in (3, 5, 7):
            self.invoke(flags[:index] + ['0' * 64] + flags[index + 1:], 1)
        self.invoke([flags[0], '../' + flags[1], *flags[2:]], 1)
        with auto_publisher.lab.worker_lock(self.state):
            self.invoke(flags, 1)
        self.tip.assert_not_called()
        self.assertFalse(self.audit.exists())

    def test_registration_interlock_before_and_after_review(self):
        marker = self.state / 'registration-pending.json'
        marker.symlink_to('missing')
        self.invoke(self.flags(), 1)
        self.assertFalse(self.audit.exists())
        self.assertTrue(marker.is_symlink())
        marker.unlink()
        self.invoke(self.flags())
        marker.write_bytes(b'{')
        self.invoke(self.flags(), 1)
        report = self.invoke(['--preflight'], 2)
        self.assertTrue(report['registrationPending'])
        self.assertEqual(report['status'], 'Blocked')
        self.assertEqual(len(report['acknowledgedRuns']), 1)
        self.assertEqual(marker.read_bytes(), b'{')

    def test_ineligible_even_with_matching_pins(self):
        for path, changes in (
                (self.readback, {'rows': [{'appId': APP_ID, 'outcome': 'Missing', 'audience': None}]}),
                (self.readback, {'failure': 'RegistrationUncertain'}), (self.readback, {'failure': None}),
                (self.readback, {'selectedAppIds': [APP_ID], 'completedCount': 0,
                                 'issueSha256': self.args.issue_sha256}),
                (self.readback, {'issue': 151.0}), (self.issue, {'issue': {}}),
                (self.draft, {'schemaVersion': True}), (self.draft, {'records': [{}]})):
            with self.subTest(file=path.name, changes=changes):
                original = path.read_bytes()
                self.write(path, json.loads(original) | changes)
                self.pin()
                self.invoke(self.flags(), 1)
                self.assertFalse(self.audit.exists())
                path.write_bytes(original)
        self.tip.assert_not_called()

    def test_missing_corrupt_or_changed_receipts(self):
        for reviewed in (False, True):
            if reviewed:
                self.invoke(self.flags())
            for path in (self.readback, self.issue, self.draft):
                original = path.read_bytes()
                for raw in (None, b'{', original + b' '):
                    with self.subTest(reviewed=reviewed, file=path.name, missing=raw is None):
                        if raw is None:
                            path.unlink()
                        else:
                            path.write_bytes(raw)
                        self.invoke(self.flags(), 1)
                        report = self.invoke(['--preflight'], 2)
                        self.assertEqual(report['acknowledgedRuns'], [])
                        if raw is None:
                            self.assertEqual(report['runs'][0]['reason'], 'IncompleteRun')
                        self.assertEqual(self.audit.exists(), reviewed)
                        path.write_bytes(original)
                        path.chmod(0o600)

    def test_review_tampering_unsafe_paths_and_orphans(self):
        self.invoke(self.flags())
        original = self.audit.read_bytes()
        for changes in ({'run': 'other'}, {'pins': {}}, {'note': 'edited'}, {'reviewedAt': 'bad'},
                        {'note': ''}, {'extra': True}, {'sha256': '0' * 64}, None):
            with self.subTest(changes=changes):
                if changes is None:
                    self.audit.write_bytes(b'{')
                else:
                    self.write(self.audit, json.loads(original) | changes)
                damaged = self.audit.read_bytes()
                self.invoke(self.flags(), 1)
                self.assertEqual(self.audit.read_bytes(), damaged)
                report = self.invoke(['--preflight'], 2)
                self.assertEqual(report['runs'], [{'run': self.run_dir.name, 'reason': 'InvalidLegacyEmptyReview'}])
                self.assertFalse(report['acknowledgedRuns'])
        self.audit.write_bytes(original)
        self.audit.chmod(0o644)
        self.invoke(['--preflight'], 2)
        self.audit.unlink()
        self.audit.symlink_to('missing')
        self.invoke(self.flags(), 1)
        self.invoke(['--preflight'], 2)
        self.audit.unlink()
        self.audit.write_bytes(original)
        self.audit.chmod(0o600)
        self.run_dir.rename(self.journal / 'moved')
        self.assertFalse(self.invoke(['--preflight'], 2)['acknowledgedRuns'])


class PublicCatalogPublication(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = str(root / 'source')
        self.remote = str(root / 'remote.git')
        subprocess.check_call(['git', 'init', '-q', self.repo])
        subprocess.check_call(['git', 'init', '-q', '--bare', self.remote])
        self.enterContext(patch.object(publisher, 'DATA_URL', self.remote))
        for path, format_name, version in zip(publisher.CATALOG_FILES, (
            'TokenForgeApplicationMetadata', 'TokenForgeNonVerifiedApplications',
            'TokenForgeVerifiedApplicationEvidence',
        ), (2, 1, 1)):
            self.write(path, {'Format': format_name, 'SchemaVersion': version, 'Applications': {}})
        ingest = auto_publisher.load_tool('Invoke-TokenForgePublicCatalogIngestion.py')
        stamps = [dict(source=name, url=f'https://raw.githubusercontent.com/{repo}/{branch}/{path}',
                       revision='1'*40, sha256='a'*64, currentIdCount=0)
                  for name, (repo, branch, path) in ingest.SOURCES.items()]
        self.update(publisher.CATALOG_FILES[1], Applications={APP_ID: pending(APP_ID)}, Upstream=stamps)
        self.parent = self.commit('Reviewed baseline')
        self.git('push', self.remote, f'{self.parent}:{publisher.DATA_REF}')

    def git(self, *args):
        return subprocess.check_output(['git', '-C', self.repo, *args],
                                       stderr=subprocess.PIPE, text=True).strip()

    def write(self, path, document):
        (Path(self.repo) / path).write_text(json.dumps(document), encoding='utf-8')

    def update(self, path, **fields):
        doc = json.loads((Path(self.repo) / path).read_bytes())
        self.write(path, dict(doc, **fields))

    def commit(self, message):
        self.git('add', '.')
        return self.commit_index(message)

    def commit_index(self, message):
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test',
                 'commit', '-qm', message)
        return self.git('rev-parse', 'HEAD')

    def candidate(self):
        self.update(publisher.CATALOG_FILES[1], Applications={APP_ID: pending(APP_ID), OTHER_APP_ID: pending(OTHER_APP_ID)})
        with patch.dict(os.environ, GIT_COMMITTER_DATE='2026-01-07T01:00:00+03:00'):
            commit = self.commit('Add a public candidate')
        receipt = publisher.review(self.repo, self.parent, commit)
        return commit, receipt

    def test_review_and_publish_exact_bytes_and_reuse(self):
        candidate, receipt = self.candidate()
        parsed = json.loads(receipt)
        path = publisher.CATALOG_FILES[1]
        self.assertEqual(parsed['candidate'], candidate)
        self.assertEqual(parsed['expectedParent'], self.parent)
        self.assertTrue(parsed['changes'][path]['applications'][OTHER_APP_ID]['added'])
        self.assertEqual(parsed['sha256'][path], hashlib.sha256((Path(self.repo) / path).read_bytes()).hexdigest())
        digest = hashlib.sha256(receipt).hexdigest()
        self.assertEqual(publisher.publish(self.repo, self.parent, candidate, digest)['status'], 'Published')
        self.assertEqual(publisher.publish(self.repo, self.parent, candidate, digest)['status'], 'AlreadyPublished')
        self.assertEqual(publisher.remote_tip(self.repo), candidate)

    def test_exact_quality_policy_and_inconsistent_reports(self):
        candidate, receipt = self.candidate()
        review = json.loads(receipt)
        gate = publisher.import_module('Test-TokenForgeCatalogQuality')
        report = gate.evaluate(self.repo, self.parent, candidate, '2026-01-06')
        self.assertIs(report['passed'], False)
        self.assertEqual(publisher.publication_quality(self.repo, review), {
            'policy': 'RegressionOnlyV1', 'maxAgeDays': 30, 'asOf': '2026-01-06T23:59:59.9999999Z',
            'blocking': {}, 'unresolvedInherited': {'MissingDate': 3}})
        for override in ({'noNewBlockers': 1}, {'passed': True}, {'blocking': {'Future': 1}},
                         {'candidate': self.parent}, {'baseline': candidate}, {'exceptionsSha256': 'a'*64},
                         {'maxAgeDays': 31}, {'asOf': '2026-01-07'}, {'findings': []},
                         {'snapshots': [report['snapshots'][0], dict(report['snapshots'][1], sha256={})]}):
            with (self.subTest(fields=list(override)), patch.object(gate, 'evaluate', return_value=report | override),
                  self.assertRaises(publisher.QualityRefused)):
                publisher.publication_quality(self.repo, review)

    def test_stale_addition_refused_but_historical_observation_survives(self):
        self.update(publisher.CATALOG_FILES[1], Applications={APP_ID: pending(APP_ID), OTHER_APP_ID: pending(OTHER_APP_ID)})
        with patch.dict(os.environ, GIT_COMMITTER_DATE='2026-03-01T00:00:00Z'):
            candidate = self.commit('Stale observation')
        receipt = publisher.review(self.repo, self.parent, candidate)
        digest = hashlib.sha256(receipt).hexdigest()
        with interrupted_push() as push, self.assertRaisesRegex(publisher.QualityRefused, 'NewStale'):
            publisher.publish(self.repo, self.parent, candidate, digest)
        push.assert_not_called()
        self.assertEqual(publisher.remote_tip(self.repo), self.parent)
        self.assertEqual(receipt, publisher.review(self.repo, self.parent, candidate))
        self.update(publisher.CATALOG_FILES[1], UpdatedAt='2026-03-02')
        child = self.commit('Later catalog')
        for tip, status in ((candidate, 'AlreadyPublished'), (child, 'PublishedThenAdvanced')):
            self.git('push', self.remote, f'{tip}:{publisher.DATA_REF}')
            self.assertEqual(publisher.publish(self.repo, self.parent, candidate, digest)['status'], status)

    def automatic(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        state, journal = root / 'state', root / 'journal'
        state.mkdir(mode=0o700)
        journal.mkdir(mode=0o700)
        checked = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=5)
        snapshot = {'issue': {'number': 151, 'html_url': 'https://github.com/nathanmcnulty/TokenForge/issues/151',
                              'node_id': 'fixture', 'updated_at': checked.strftime('%Y-%m-%dT%H:%M:%SZ'),
                              'body': '<!-- tokenforge-signin-review:v3 -->\n' + '\n'.join(
                                  f'- `{app}` | sign-in | audience unknown | publisher unknown'
                                  for app in (APP_ID, OTHER_APP_ID, '11111111-1111-1111-1111-111111111111'))}}
        config = {'issueNodeId': 'fixture', 'issuer': 'fixture'}

        def private_file(path, document):
            digest = auto_publisher.lab.write_json(path, document)
            path.chmod(0o600)
            return digest

        def run(timestamp, rows, failure=None, *, legacy=False, **overrides):
            path = state / (timestamp.strftime('%Y%m%dT%H%M%SZ') + '-fixture')
            path.mkdir(mode=0o700)
            pin = private_file(path / 'issue.json', snapshot)
            selected = [row['appId'] for row in rows]
            if failure:
                selected.append('11111111-1111-1111-1111-111111111111')
            receipt = {'checkedAt': timestamp.isoformat(), 'catalogCommit': self.parent,
                       'issue': 151, 'rows': rows, 'failure': failure,
                       'selectedAppIds': selected, 'completedCount': len(rows), 'issueSha256': pin}
            if legacy:
                for field in ('selectedAppIds', 'completedCount', 'issueSha256'):
                    del receipt[field]
            digest = private_file(path / 'readback.json', receipt | overrides)
            records = auto_publisher.lab.draft_records(rows, digest, timestamp.date().isoformat())
            private_file(path / 'reviewed-draft.json', {
                'format': 'TokenForgeReviewedAppIdEvidence', 'schemaVersion': 1, 'issue': 151,
                'issuer': config['issuer'], 'records': records})
            return path

        key, signers = root / 'key', root / 'signers'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
        signers.write_text('fixture namespaces="tokenforge-appid-review" ' + key.with_suffix('.pub').read_text())
        signers.chmod(0o600)
        args = SimpleNamespace(repo=self.repo, state=state, journal=journal, config=None,
                               signing_key=key, allowed_signers=signers, publish=True)
        self.enterContext(patch.object(auto_publisher.publisher, 'DATA_URL', self.remote))
        self.enterContext(patch.object(auto_publisher.lab, 'load_config', return_value=config))
        self.enterContext(patch.object(auto_publisher.lab, 'read_queue', return_value=snapshot))
        return args, checked, run

    def assert_quality_refusal(self, app, audience, reason):
        args, checked, run = self.automatic()
        run(checked, [{'appId': app, 'outcome': 'MicrosoftOwner', 'audience': audience}])
        for args.publish in (False, True):
            with (self.subTest(publish=args.publish), interrupted_push() as push,
                  patch.object(auto_publisher.tempfile, 'mkdtemp', side_effect=AssertionError('opened journal')),
                  self.assertRaisesRegex(auto_publisher.publisher.QualityRefused, reason)):
                auto_publisher.publish_ready(args)
            push.assert_not_called()
            self.assertEqual(list(args.journal.iterdir()), [])
            self.assertEqual(publisher.remote_tip(self.repo), self.parent)

    def test_new_owner_without_prior_discovery_has_no_claims(self):
        self.assert_quality_refusal(OTHER_APP_ID, None, '"blocking": {"MissingProvenance": 1}')

    def test_signed_audience_date_allows_supported_promotion(self):
        args, checked, run = self.automatic()
        run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': 'AzureADMultipleOrgs'}])
        result = auto_publisher.publish_ready(args)
        self.assertEqual(result['status'], 'Published')
        tip = publisher.remote_tip(self.repo)
        docs, _ = publisher.PublicCatalogReview(self.repo, tip).snapshot()
        row = docs[2]['Applications'][APP_ID]
        self.assertEqual(row['SignInAudienceReview']['ObservedOn'], checked.date().isoformat())
        self.assertEqual(row['SignInAudienceReview']['EvidenceIds'], row['AudienceReviewedEvidenceIds'])

    def test_prior_without_upstream_ledger_cannot_authorize(self):
        path = publisher.CATALOG_FILES[1]
        doc = json.loads((Path(self.repo) / path).read_bytes())
        del doc['Upstream']
        self.write(path, doc)
        self.parent = self.commit('Missing upstream ledger')
        self.git('push', self.remote, f'{self.parent}:{publisher.DATA_REF}')
        self.assert_quality_refusal(APP_ID, None, 'Invalid catalog quality')

    def test_index_reuses_only_complete_runs_and_retains_contradictions(self):
        args, checked, run = self.automatic()
        contrary = run(checked, [{'appId': APP_ID, 'outcome': 'ManagedIdentity', 'audience': None}], legacy=True)
        self.assertEqual(auto_publisher.publish_ready(args)['status'], 'NoWork')
        index = args.state / '.run-index.json'
        self.assertEqual(index.stat().st_mode & 0o777, 0o600)
        positive = run(checked + timedelta(seconds=1), [
            {'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}])
        partial = run(checked + timedelta(seconds=2), [
            {'appId': OTHER_APP_ID, 'outcome': 'Missing', 'audience': None}], failure='LookupFailed')
        with patch.object(auto_publisher, 'read_run', wraps=auto_publisher.read_run) as read:
            for expected in ([positive, partial], [partial]):
                result = auto_publisher.publish_ready(args)
                self.assertEqual(result['reasons'], {'ManagedIdentity': 1})
                self.assertEqual([call.args[0] for call in read.call_args_list], expected)
                read.reset_mock()
            (contrary / 'reviewed-draft.json').unlink()
            for _ in range(2):
                self.assertEqual(auto_publisher.publish_ready(args)['reasons'], {'ManagedIdentity': 1})
                self.assertEqual([call.args[0] for call in read.call_args_list], [contrary, partial])
                read.reset_mock()
        self.assertEqual(publisher.remote_tip(self.repo), self.parent)

    def test_index_rechecks_every_file_even_when_size_and_mtime_match(self):
        args, checked, run = self.automatic()
        path = run(checked, [{'appId': APP_ID, 'outcome': 'Missing', 'audience': None}])
        auto_publisher.publish_ready(args)
        for name in ('issue.json', 'readback.json', 'reviewed-draft.json'):
            with self.subTest(name=name):
                file = path / name
                original, info = file.read_bytes(), file.stat()
                file.write_bytes(b'!' + original[1:])
                os.utime(file, ns=(info.st_atime_ns, info.st_mtime_ns))
                result = auto_publisher.publish_ready(args)
                self.assertEqual(result['status'], 'Blocked')
                self.assertEqual(result['runs'][0]['run'], path.name)
                file.write_bytes(original)
        auto_publisher.lab.load_config.return_value['issuer'] = 'changed'
        with self.assertRaisesRegex(ValueError, 'draft disagrees'):
            auto_publisher.publish_ready(args)

    def test_corrupt_index_rebuilds_from_disk_and_preflight_bypasses_it(self):
        args, checked, run = self.automatic()
        path = run(checked, [{'appId': APP_ID, 'outcome': 'Missing', 'audience': None}])
        auto_publisher.publish_ready(args)
        index = args.state / '.run-index.json'
        clean = index.read_bytes()
        with patch.object(auto_publisher, 'read_run', wraps=auto_publisher.read_run) as read:
            self.assertEqual(auto_publisher.publish_ready(args)['status'], 'NoWork')
            read.assert_not_called()
            self.assertEqual(auto_publisher.preflight(args)['status'], 'Clear')
            read.assert_called_once()
            for damaged in (b'{', clean.replace(b'Missing', b'MicrosoftOwner')):
                index.write_bytes(damaged)
                read.reset_mock()
                self.assertEqual(auto_publisher.publish_ready(args)['status'], 'NoWork')
                read.assert_called_once()
                self.assertEqual(read.call_args.args[0], path)
                self.assertEqual(index.read_bytes(), clean)

    def test_torn_readback_blocks_even_with_a_complete_positive(self):
        args, checked, run = self.automatic()
        run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}])
        torn = run(checked + timedelta(seconds=1), [
            {'appId': APP_ID, 'outcome': 'ManagedIdentity', 'audience': None}])
        (torn / 'readback.json').write_bytes(b'{"catalogCommit":')
        result = auto_publisher.publish_ready(args)
        self.assertEqual(result['status'], 'Blocked')
        self.assertEqual(result['runs'], [{'run': torn.name, 'reason': 'CorruptReadback'}])
        self.assertEqual(list(args.journal.iterdir()), [])
        self.assertEqual(publisher.remote_tip(self.repo), self.parent)
        (torn / 'readback.json').write_bytes(b'{}')
        self.assertEqual(auto_publisher.publish_ready(args)['runs'], result['runs'])

    def test_corrupt_receipt_message_identifies_run_without_private_path(self):
        error = auto_publisher.CorruptReceipt(Path('/private/state/example-run/readback.json'))
        self.assertIn('CorruptReadback', str(error))
        self.assertIn('example-run', str(error))
        self.assertNotIn('/private/state', str(error))

    def test_bound_partial_is_informational_and_can_promote_completed_prefix(self):
        args, checked, run = self.automatic()
        path = run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}],
                   failure='LookupFailed')
        result = auto_publisher.preflight(args)
        self.assertEqual((result['status'], result['runs']), ('Clear', []))
        self.assertEqual(result['partialRuns'], [{'run': path.name, 'failure': 'LookupFailed'}])
        published = auto_publisher.publish_ready(args)
        self.assertEqual((published['status'], published['promotions']), ('Published', 1))

    def test_preflight_preserves_local_diagnostics_when_remote_unavailable(self):
        args, checked, run = self.automatic()
        with patch.object(auto_publisher.publisher, 'remote_tip', side_effect=OSError):
            path = run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}])
            (path / 'readback.json').write_bytes(b'{')
            result = auto_publisher.preflight(args)
        self.assertEqual((result['status'], result['reason']), ('Blocked', 'RemoteTipUnavailable'))
        self.assertEqual(result['runs'], [{'run': path.name, 'reason': 'CorruptReadback'}])
        self.assertFalse((args.state / '.worker.lock').exists())

    def test_read_only_preflight_reports_runs_and_rechecks_uncertain_attempt(self):
        args, checked, run = self.automatic()
        row = {'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}
        run(checked, [row])
        with interrupted_push(), self.assertRaises(OSError):
            auto_publisher.publish_ready(args)
        work, = args.journal.glob('review-*')
        candidate = json.loads((work / 'authorization.json').read_bytes())['candidate']
        torn = run(checked + timedelta(seconds=1), [row])
        (torn / 'readback.json').write_bytes(b'{')
        missing = run(checked + timedelta(seconds=2), [row])
        (missing / 'reviewed-draft.json').unlink()
        empty = args.state / '20260101T000000Z-empty'
        empty.mkdir(mode=0o700)

        def snapshot():
            return {p: p.stat().st_mtime_ns for root in (args.state, args.journal, Path(self.repo) / '.git')
                    for p in root.rglob('*')}

        with (patch.object(auto_publisher.publisher, 'publish', side_effect=AssertionError),
              patch.object(auto_publisher.publisher, 'fetch_tip', side_effect=AssertionError),
              patch.object(auto_publisher.lab, 'read_queue', side_effect=AssertionError)):
            for status in ('ReconciliationRequired', 'AlreadyPublished', 'PublishedThenAdvanced'):
                if status == 'AlreadyPublished':
                    self.git('push', self.remote, f'{candidate}:{publisher.DATA_REF}')
                elif status == 'PublishedThenAdvanced':
                    self.git('checkout', '-q', candidate)
                    self.update(publisher.CATALOG_FILES[0], UpdatedAt='2026-12-12')
                    child = self.commit('Later publication')
                    self.git('push', self.remote, f'{child}:{publisher.DATA_REF}')
                before = snapshot()
                result = auto_publisher.preflight(args)
                self.assertEqual(before, snapshot())
                self.assertEqual(result['status'], 'Blocked')
                self.assertEqual({r['run']: r['reason'] for r in result['runs']},
                                 {torn.name: 'CorruptReadback', missing.name: 'IncompleteRun',
                                  empty.name: 'IncompleteRun'})
                transaction, = result['transactions']
                self.assertEqual((transaction['commit'], transaction['status']), (candidate, status))
            with patch.object(auto_publisher.publisher, 'remote_tip', return_value='e' * 40):
                transaction, = auto_publisher.preflight(args)['transactions']
                self.assertEqual((transaction['commit'], transaction['status']), (candidate, 'ReconciliationRequired'))

    def test_legacy_public_ingestion_survives_manual_and_automatic_promotion(self):
        ingest = auto_publisher.load_tool('Invoke-TokenForgePublicCatalogIngestion.py')
        args, checked, run = self.automatic()
        root = args.state.parent
        captures = root / 'captures'
        captures.mkdir()
        stamps, observations = [], {}
        for name, (repo, branch, path) in ingest.SOURCES.items():
            raw = b'{"apps":{},"resourceidentifiers":{}}' if name == 'roadtools' else b'[]'
            (captures / (name + '.json')).write_bytes(raw)
            stamps.append(dict(source=name, url=f'https://raw.githubusercontent.com/{repo}/{branch}/{path}',
                               revision='1'*40, sha256=hashlib.sha256(raw).hexdigest(), currentIdCount=0))
            observations[name] = dict(revision='1'*40, checkedAt='2026-01-01T00:00:00Z')
        url = next(s['url'] for s in stamps if s['source'] == 'microsoftApps')
        claim = dict(Evidence='PublishedEntraDocs', Location=url, SourceName=url, Name='Example',
                     IsResourceCandidate=False)
        observations['microsoftApps'].update(revision='2'*40, sha256='a'*64)
        baseline = dict(Upstream=stamps, Applications={})
        projection = dict(inputRecordCount=2, quarantinedRecordCount=0, projectionComplete=True,
                          applications={APP_ID: [claim], OTHER_APP_ID: [claim]})
        evidence = {}
        comparison = ingest.delta.compare(baseline, observations, dict, lambda *_: projection, evidence)
        accepted, deferred = ingest.apply_policy([{'Applications': {}}, baseline], comparison, evidence)
        self.assertFalse(deferred)
        self.update(publisher.CATALOG_FILES[1], Upstream=stamps, Applications=accepted)
        self.parent = self.commit('Legacy additive policy with pending-row pins only')
        self.git('push', self.remote, f'{self.parent}:{publisher.DATA_REF}')
        path = run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}])
        draft = path / 'reviewed-draft.json'
        subprocess.run(['ssh-keygen', '-Y', 'sign', '-f', args.signing_key, '-n', 'tokenforge-appid-review',
                        draft], check=True, capture_output=True)

        def pin(file):
            raw = file.read_bytes()
            (root / file.name).write_bytes(raw)
            return dict(file=file.name, sha256=hashlib.sha256(raw).hexdigest())

        job = root / 'job.json'
        job.write_text(json.dumps(dict(format='TokenForgeAppIdReviewJob', issue=151, catalogCommit=self.parent,
                                       captures='captures', snapshot=pin(path / 'issue.json'), reviewed=pin(draft),
                                       signature=pin(draft.with_suffix('.json.sig')))))
        common = ['--repo', self.repo, '--state', root / 'review.sqlite']
        subprocess.check_output([sys.executable, '-B', SCRIPTS / 'Review-TokenForgeAppIdBatch.py', *common,
                                 '--job', job, '--allowed-signers', args.allowed_signers])
        manual = json.loads(subprocess.check_output([
            sys.executable, '-B', SCRIPTS / 'Stage-TokenForgePublicCatalogUpdate.py', *common,
            '--expected-parent', self.parent, '--app-id', APP_ID]))
        automatic = auto_publisher.publish_ready(args)
        observations['microsoftApps'].update(revision='3'*40, sha256='b'*64)
        for commit in (manual['candidate'], automatic['commit']):
            with self.subTest(commit=commit):
                docs, _ = publisher.PublicCatalogReview(self.repo, commit).snapshot()
                self.assertIn(APP_ID, docs[0]['Applications'])
                replay = {}
                result = ingest.delta.compare(docs[1], observations, lambda: ingest.claim_ledger(
                    docs[0]['Applications'], docs[1]['Applications']),
                    lambda *_: dict(projection, inputRecordCount=0, applications={}), replay)
                previous, = replay[APP_ID]
                self.assertEqual((previous['previousRevision'], previous['previousCaptureSha256']),
                                 ('2'*40, 'a'*64))
                digest = ingest.delta.claims_digest(ingest.delta.claims_for([claim], url))
                self.assertEqual(set(docs[1]['PublicAdditions']), {APP_ID, OTHER_APP_ID})
                self.assertEqual(docs[1]['PublicAdditions'][APP_ID]['claimsSha256'], digest)
                self.assertTrue(result['complete'])
                auto_publisher.reviewer.read_catalog(self.repo, commit, captures)

    def test_paseo_publication_promotes_only_unambiguous_matching_readbacks(self):
        args, checked, run = self.automatic()
        journal = args.journal
        run(checked, [{'appId': app, 'outcome': 'MicrosoftOwner', 'audience': None}
                      for app in (APP_ID, OTHER_APP_ID)], failure='LookupFailed')
        run(checked + timedelta(minutes=1), [{'appId': OTHER_APP_ID, 'outcome': 'ManagedIdentity', 'audience': None}])
        draft = args.state / (checked.strftime('%Y%m%dT%H%M%SZ') + '-fixture') / 'reviewed-draft.json'
        original = draft.read_bytes()
        altered = json.loads(original)
        altered['records'][0]['receiptSha256'] = '0' * 64
        draft.write_bytes(json.dumps(altered).encode())
        with self.assertRaisesRegex(ValueError, 'disagrees with its exact readback'):
            auto_publisher.publish_ready(args)
        self.assertEqual(auto_publisher.publisher.remote_tip(self.repo), self.parent)
        draft.write_bytes(original)
        result = auto_publisher.publish_ready(args)
        self.assertEqual((result['status'], result['promotions']), ('Published', 1))
        self.assertEqual(result['blocked'], 1)
        blocked = auto_publisher.publish_ready(args)
        self.assertEqual((blocked['status'], blocked['blocked'], blocked['reasons']),
                         ('Blocked', 1, {'ManagedIdentity': 1}))
        published = auto_publisher.publisher.PublicCatalogReview(self.repo, result['commit']).snapshot()[0]
        self.assertEqual(set(published[0]['Applications']), {APP_ID})
        self.assertNotIn('SignInAudience', published[2]['Applications'][APP_ID])
        self.assertEqual(result['quality']['blocking'], {})
        self.assertEqual(result['quality']['unresolvedInherited'], {'MissingDate': 3})
        auth = json.loads((journal / result['receipt'] / 'authorization.json').read_bytes())
        self.assertEqual(auth['quality'], result['quality'])
        self.assertTrue((journal / result['receipt'] / 'reviewed.json.sig').is_file())

    def test_contradiction_has_actionable_summary(self):
        args, checked, run = self.automatic()
        run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}], legacy=True)
        run(checked + timedelta(minutes=1), [
            {'appId': APP_ID, 'outcome': 'ManagedIdentity', 'audience': None}], legacy=True)
        result = auto_publisher.publish_ready(args)
        self.assertEqual(result['status'], 'Blocked')
        self.assertEqual(result['reasons'], {'ManagedIdentity': 1})
        self.assertEqual(result['contradicted'], 1)

    def test_interrupted_contradiction_blocks_earlier_positive(self):
        args, checked, run = self.automatic()
        run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': 'AzureADMyOrg'}], legacy=True)
        later = run(checked + timedelta(minutes=1), [
            {'appId': APP_ID, 'outcome': 'OwnerOutsideRegistry', 'audience': None}], legacy=True)
        (later / 'reviewed-draft.json').unlink()
        for missing in (False, True):
            if missing:
                (later / 'issue.json').unlink()
            result = auto_publisher.publish_ready(args)
            self.assertEqual(result['status'], 'Blocked')
            self.assertEqual(result['reasons'], {'OwnerOutsideRegistry': 1})
            self.assertEqual(publisher.remote_tip(self.repo), self.parent)

    def test_incomplete_audience_conflict_and_incomplete_positive(self):
        args, checked, run = self.automatic()
        run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': 'AzureADMyOrg'}])
        later = run(checked + timedelta(minutes=1), [
            {'appId': app, 'outcome': 'MicrosoftOwner', 'audience': 'AzureADMultipleOrgs'}
            for app in (APP_ID, OTHER_APP_ID)])
        (later / 'reviewed-draft.json').unlink()
        result = auto_publisher.publish_ready(args)
        self.assertEqual(result['reasons'], {'AudienceConflict': 1, 'IncompleteRun': 1})
        self.assertEqual(publisher.remote_tip(self.repo), self.parent)

    def test_partial_prefix_must_match_selection_and_snapshot(self):
        args, checked, run = self.automatic()
        for offset, override in enumerate(({'selectedAppIds': [OTHER_APP_ID, APP_ID]},
                                           {'selectedAppIds': [APP_ID]}, {'completedCount': True},
                                           {'issueSha256': '0' * 64}, {'selectedAppIds': [APP_ID, APP_ID]},
                                           {'selectedAppIds': [APP_ID, '22222222-2222-2222-2222-222222222222']})):
            with self.subTest(override):
                path = run(checked + timedelta(seconds=offset), [
                    {'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}], 'LookupFailed', **override)
                try:
                    with self.assertRaisesRegex(ValueError, 'selection|AppId|completion'):
                        auto_publisher.publish_ready(args)
                finally:
                    path.rename(args.journal / path.name)
        self.assertEqual(publisher.remote_tip(self.repo), self.parent)

    def test_legacy_partial_cannot_authorize_promotion(self):
        args, checked, run = self.automatic()
        path = run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}],
                   'LookupFailed', legacy=True)
        result = auto_publisher.preflight(args)
        self.assertEqual(result['status'], 'Blocked')
        self.assertEqual(result['runs'], [{'run': path.name, 'reason': 'UnboundPartial'}])
        self.assertEqual(auto_publisher.publish_ready(args)['status'], 'Blocked')

    def test_restart_reconciles_lost_result_before_new_work(self):
        args, checked, run = self.automatic()
        run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}], legacy=True)
        publish = auto_publisher.publisher.publish

        def crash(*params, **options):
            publish(*params, **options)
            raise SystemExit()

        with patch.object(auto_publisher.publisher, 'publish', side_effect=crash), self.assertRaises(SystemExit):
            auto_publisher.publish_ready(args)
        work, = args.journal.glob('review-*')
        with (patch.object(auto_publisher.publisher, 'publish') as retry,
              patch.object(auto_publisher.lab, 'read_queue', side_effect=AssertionError('new work'))):
            result = auto_publisher.publish_ready(args)
            retry.assert_not_called()
        self.assertEqual(result['commit'], publisher.remote_tip(self.repo))
        self.assertEqual(json.loads((work / 'result.json').read_bytes())['state'], 'confirmed')
        self.assertEqual(auto_publisher.publish_ready(args)['status'], 'NoWork')

    def test_unconfirmed_attempt_blocks_redispatch(self):
        args, checked, run = self.automatic()
        run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}], legacy=True)
        with interrupted_push() as push:
            with self.assertRaises(OSError):
                auto_publisher.publish_ready(args)
            for _ in range(2):
                result = auto_publisher.publish_ready(args)
                self.assertEqual(result['state'], 'reconciliation-required')
            push.assert_called_once()
        self.assertEqual(publisher.remote_tip(self.repo), self.parent)

    def interrupted_publication(self):
        args, checked, run = self.automatic()
        run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}])
        with interrupted_push(), self.assertRaises(OSError):
            auto_publisher.publish_ready(args)
        work, = args.journal.glob('review-*')
        args.resolve_reconciliation = work.name
        args.resolution = 'abandoned'
        args.note = 'Reviewed private incident 123'
        args.publish = False
        return args, work, json.loads((work / 'result.json').read_bytes())

    def test_abandon_untouched_ref_preserves_audit_and_unblocks_preparation(self):
        args, work, previous = self.interrupted_publication()
        before = {file: file.read_bytes() for file in work.iterdir()}
        self.assertEqual(auto_publisher.preflight(args)['status'], 'Blocked')
        args.resolution = 'confirmed'
        with self.assertRaisesRegex(ValueError, 'disagrees'):
            auto_publisher.resolve_reconciliation(args)
        self.assertEqual(before, {file: file.read_bytes() for file in work.iterdir()})
        command = ['publisher', '--repo', args.repo, '--config', 'fixture', '--state', str(args.state),
                   '--journal', str(args.journal), '--resolve-reconciliation', work.name,
                   '--resolution', 'abandoned', '--note', args.note]
        with (patch.object(sys, 'argv', command), patch.object(os, 'umask'),
              patch.dict(os.environ, {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}, clear=True),
              patch('builtins.print') as output, patch.object(auto_publisher.publisher, 'publish') as push):
            auto_publisher.main()
            push.assert_not_called()
            self.assertNotIn(args.note, output.call_args.args[0])
        audit = json.loads((work / 'resolution.json').read_bytes())
        self.assertEqual(audit.pop('previousResult'), previous)
        self.assertEqual(audit, json.loads((work / 'result.json').read_bytes()))
        self.assertEqual((audit['state'], audit['note'], audit['tip']), ('resolved-abandoned', args.note, self.parent))
        self.assertEqual(datetime.fromisoformat(audit['resolvedAt']).tzinfo, timezone.utc)
        for name in ('resolution.json', 'result.json'):
            self.assertEqual((work / name).stat().st_mode & 0o777, 0o600)
        for file, raw in before.items():
            if file.name != 'result.json':
                self.assertEqual(file.read_bytes(), raw)
        self.assertEqual(auto_publisher.preflight(args)['status'], 'Clear')
        self.assertEqual(auto_publisher.publish_ready(args)['status'], 'Ready')
        with self.assertRaisesRegex(ValueError, 'pending reconciliation'):
            auto_publisher.resolve_reconciliation(args)

    def test_confirmation_at_exact_tip(self):
        self.check_confirmation(advanced=False)

    def test_confirmation_at_descendant(self):
        self.check_confirmation(advanced=True)

    def test_cannot_abandon_with_shallow_history(self):
        args, work, previous = self.interrupted_publication()
        self.git('fetch', '--depth=1', self.remote, publisher.DATA_REF)
        with self.assertRaisesRegex(ValueError, 'shallow history'):
            auto_publisher.resolve_reconciliation(args)
        self.assertFalse((work / 'resolution.json').exists())
        self.assertEqual(json.loads((work / 'result.json').read_bytes()), previous)

    def check_confirmation(self, *, advanced):
        args, work, previous = self.interrupted_publication()
        candidate = tip = previous['commit']
        if advanced:
            self.git('checkout', '-q', candidate)
            self.update(publisher.CATALOG_FILES[0], UpdatedAt='2026-12-12')
            tip = self.commit('Advance beyond the candidate')
        self.git('push', self.remote, f'{tip}:{publisher.DATA_REF}')
        with self.assertRaisesRegex(ValueError, 'disagrees'):
            auto_publisher.resolve_reconciliation(args)
        self.assertFalse((work / 'resolution.json').exists())
        args.resolution = 'confirmed'
        result = auto_publisher.resolve_reconciliation(args)
        self.assertEqual((result['state'], result['commit'], result['tip']),
                         ('resolved-confirmed', candidate, tip))
        self.assertEqual(auto_publisher.preflight(args)['transactions'], [])
        self.assertEqual(auto_publisher.publish_ready(args)['status'], 'NoWork')

    def test_resolution_refuses_invalid_targets_conflicts_and_tip_races(self):
        args, work, previous = self.interrupted_publication()
        for name in ('../' + work.name, 'review-unknown', work.name + '/..', 'review-*'):
            args.resolve_reconciliation = name
            with self.assertRaises((OSError, ValueError)):
                auto_publisher.resolve_reconciliation(args)
        args.resolve_reconciliation = work.name
        with auto_publisher.lab.worker_lock(args.state), self.assertRaises(BlockingIOError):
            auto_publisher.resolve_reconciliation(args)
        with (patch.object(auto_publisher.publisher, 'remote_tip', side_effect=[self.parent, previous['commit']]),
              self.assertRaisesRegex(ValueError, 'tip changed')):
            auto_publisher.resolve_reconciliation(args)
        options = ['--repo', args.repo, '--config', 'fixture', '--state', str(args.state), '--journal', str(args.journal)]
        resolve = ['--resolve-reconciliation', work.name, '--resolution', 'abandoned', '--note']
        for flags in (resolve + [' '], resolve + ['why', '--publish'], resolve + ['why', '--preflight'],
                      ['--resolution', 'abandoned'], ['--note', 'why'], resolve[:2]):
            with (patch.object(sys, 'argv', ['publisher', *options, *flags]), patch.object(os, 'umask'),
                  patch.object(sys, 'stderr'), self.assertRaises(SystemExit) as exit_code):
                auto_publisher.main()
            self.assertEqual(exit_code.exception.code, 2)
        self.assertFalse((work / 'resolution.json').exists())
        self.assertEqual(json.loads((work / 'result.json').read_bytes()), previous)
        (work / 'attempted.json').unlink()
        with self.assertRaisesRegex(ValueError, 'Missing publication attempt'):
            auto_publisher.resolve_reconciliation(args)

    def test_legacy_resolution_requires_stored_uncertain_result_and_review_pin(self):
        args, _, _ = self.automatic()
        candidate, review = self.candidate()
        work = args.journal / 'review-legacy'
        work.mkdir(mode=0o700)
        auth = {'policy': 'PaseoMicrosoftOwnerV1', 'candidate': candidate, 'expectedParent': self.parent,
                'reviewSha256': '0' * 64, 'sourceRuns': {}}
        auto_publisher.lab.write_json(work / 'authorization.json', auth)
        args.resolve_reconciliation = work.name
        args.resolution = 'abandoned'
        args.note = 'Investigated old attempt'
        args.publish = False
        with self.assertRaisesRegex(ValueError, 'pending reconciliation'):
            auto_publisher.resolve_reconciliation(args)
        self.assertEqual(auto_publisher.publish_ready(args)['state'], 'reconciliation-required')
        with self.assertRaisesRegex(ValueError, 'authorized review'):
            auto_publisher.resolve_reconciliation(args)
        auth['reviewSha256'] = hashlib.sha256(review).hexdigest()
        auto_publisher.lab.write_json(work / 'authorization.json', auth, replace=True)
        self.assertEqual(auto_publisher.resolve_reconciliation(args)['state'], 'resolved-abandoned')
        self.assertEqual(auto_publisher.preflight(args)['status'], 'Clear')

    def test_interrupted_resolution_recovers_without_exposing_note_or_rewriting_audit(self):
        args, work, previous = self.interrupted_publication()
        with patch.object(auto_publisher, 'save_result', side_effect=OSError), self.assertRaises(OSError):
            auto_publisher.resolve_reconciliation(args)
        audit = (work / 'resolution.json').read_bytes()
        self.assertEqual(json.loads((work / 'result.json').read_bytes()), previous)
        report = auto_publisher.preflight(args)
        self.assertEqual(report['status'], 'Blocked')
        self.assertNotIn(args.note, str(report))
        self.assertEqual(auto_publisher.publish_ready(args)['status'], 'Ready')
        self.assertEqual((work / 'resolution.json').read_bytes(), audit)
        self.assertEqual(json.loads((work / 'result.json').read_bytes())['state'], 'resolved-abandoned')
        (work / 'resolution.json').unlink()
        self.assertEqual(auto_publisher.preflight(args)['status'], 'Blocked')

    def test_legacy_unfinished_journal_recovers_ancestor_without_writing(self):
        args, _, _ = self.automatic()
        candidate, receipt = self.candidate()
        self.update(publisher.CATALOG_FILES[1], UpdatedAt='2026-12-12')
        child = self.commit('Later publication')
        self.git('push', self.remote, f'{child}:{publisher.DATA_REF}')
        work = args.journal / 'review-legacy'
        work.mkdir(mode=0o700)
        auto_publisher.lab.write_json(work / 'authorization.json', {
            'policy': 'PaseoMicrosoftOwnerV1', 'candidate': candidate, 'expectedParent': self.parent,
            'reviewSha256': hashlib.sha256(receipt).hexdigest(), 'sourceRuns': {}})
        with patch.object(auto_publisher.publisher, 'publish') as retry:
            result = auto_publisher.publish_ready(args)
            retry.assert_not_called()
        self.assertEqual((result['state'], result['status'], result['commit'], result['tip']),
                         ('confirmed', 'PublishedThenAdvanced', candidate, child))

    def test_missing_attempt_cannot_downgrade_uncertain_outcome(self):
        args, checked, run = self.automatic()
        run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}])
        with interrupted_push() as push:
            with self.assertRaises(OSError):
                auto_publisher.publish_ready(args)
            work, = args.journal.glob('review-*')
            (work / 'attempted.json').unlink()
            with self.assertRaisesRegex(ValueError, 'Missing publication attempt'):
                auto_publisher.publish_ready(args)
            push.assert_called_once()

    def test_prepared_dry_run_does_not_block_publication(self):
        args, checked, run = self.automatic()
        run(checked, [{'appId': APP_ID, 'outcome': 'MicrosoftOwner', 'audience': None}], legacy=True)
        args.publish = False
        ready = auto_publisher.publish_ready(args)
        self.assertEqual(ready['state'], 'prepared')
        args.publish = True
        self.assertEqual(auto_publisher.publish_ready(args)['state'], 'confirmed')

    def test_remote_child_confirms_candidate_after_push_and_on_retry(self):
        candidate, receipt = self.candidate()
        self.update(publisher.CATALOG_FILES[1], UpdatedAt='2026-12-12')
        child = self.commit('Later publication')
        tip = publisher.remote_tip

        def advance(repo):
            if tip(repo) == candidate:
                self.git('push', self.remote, f'{child}:{publisher.DATA_REF}')
            return tip(repo)

        with patch.object(publisher, 'remote_tip', side_effect=advance):
            for _ in range(2):
                result = publisher.publish(self.repo, self.parent, candidate, hashlib.sha256(receipt).hexdigest())
                self.assertEqual(result, {'status': 'PublishedThenAdvanced', 'commit': candidate, 'tip': child})
        self.assertEqual(tip(self.repo), child)

    def test_rejects_rewritten_read_or_push_destination(self):
        candidate, receipt = self.candidate()
        digest = hashlib.sha256(receipt).hexdigest()
        alternate = self.remote + '.alternate'
        subprocess.check_call(['git', 'init', '-q', '--bare', alternate])
        self.git('push', alternate, f'{self.parent}:{publisher.DATA_REF}')
        for rewrite in ('insteadOf', 'pushInsteadOf'):
            with self.subTest(rewrite=rewrite):
                key = f'url.{alternate}.{rewrite}'
                self.git('config', key, self.remote)
                try:
                    with self.assertRaisesRegex(ValueError, 'rewrites the reviewed publication destination'):
                        publisher.publish(self.repo, self.parent, candidate, digest)
                finally:
                    self.git('config', '--unset', key)
                self.assertEqual(publisher.remote_tip(self.repo), self.parent)
                with patch.object(publisher, 'DATA_URL', alternate):
                    self.assertEqual(publisher.remote_tip(self.repo), self.parent)

    def test_rejects_extra_gitlink_when_git_ignores_submodules(self):
        self.update(publisher.CATALOG_FILES[1], Applications={APP_ID: excluded()})
        self.git('add', '.')
        self.git('update-index', '--add', '--cacheinfo', f'160000,{self.parent},unreviewed-submodule')
        candidate = self.commit_index('Add a catalog entry and an unrelated gitlink')
        self.git('config', 'diff.ignoreSubmodules', 'all')
        with self.assertRaisesRegex(ValueError, 'only the public catalog files'):
            publisher.review(self.repo, self.parent, candidate)

    def test_wrong_digest_and_stale_parent(self):
        candidate, receipt = self.candidate()
        with self.assertRaisesRegex(ValueError, 'Approval digest'):
            publisher.publish(self.repo, self.parent, candidate, '0' * 64)
        self.assertEqual(publisher.remote_tip(self.repo), self.parent)
        self.git('push', self.remote, f'{candidate}:{publisher.DATA_REF}')
        self.git('reset', '--hard', self.parent)
        self.update(publisher.CATALOG_FILES[1], Applications={APP_ID: excluded()})
        competing = self.commit('A competing proposal')
        other_receipt = publisher.review(self.repo, self.parent, competing)
        with self.assertRaisesRegex(ValueError, 'Publication parent changed'):
            publisher.publish(self.repo, self.parent, competing, hashlib.sha256(other_receipt).hexdigest())
        self.assertEqual(publisher.remote_tip(self.repo), candidate)

    def test_lease_refuses_race_after_initial_read(self):
        candidate, receipt = self.candidate()
        self.git('reset', '--hard', self.parent)
        self.update(publisher.CATALOG_FILES[1], Applications={APP_ID: excluded()})
        competing = self.commit('A competing proposal')
        original_tip = publisher.remote_tip

        def move_after_read(repo):
            tip = original_tip(repo)
            if tip == self.parent:
                self.git('push', self.remote, f'{competing}:{publisher.DATA_REF}')
            return tip

        with patch.object(publisher, 'remote_tip', side_effect=move_after_read):
            with self.assertRaisesRegex(ValueError, 'Publication not confirmed'):
                publisher.publish(self.repo, self.parent, candidate, hashlib.sha256(receipt).hexdigest())
        self.assertEqual(publisher.remote_tip(self.repo), competing)

    def test_accepts_confirmation_after_lost_acknowledgement(self):
        candidate, receipt = self.candidate()
        original_run = subprocess.run

        def lose_push_result(args, **kwargs):
            result = original_run(args, **kwargs)
            if 'push' in args:
                raise subprocess.TimeoutExpired(args, kwargs['timeout'])
            return result

        with patch.object(publisher.subprocess, 'run', side_effect=lose_push_result):
            result = publisher.publish(self.repo, self.parent, candidate, hashlib.sha256(receipt).hexdigest())
        self.assertEqual(result['status'], 'Published')

    def test_rejects_extra_paths_and_non_direct_history(self):
        candidate, _ = self.candidate()
        (Path(self.repo) / 'private.log').write_text('synthetic local file', encoding='utf-8')
        descendant = self.commit('Add an unrelated file')
        with self.assertRaisesRegex(ValueError, 'directly on the expected parent'):
            publisher.review(self.repo, self.parent, descendant)
        with self.assertRaisesRegex(ValueError, 'only the public catalog files'):
            publisher.review(self.repo, candidate, descendant)

    def test_rejects_verified_application_without_evidence(self):
        self.update(publisher.CATALOG_FILES[1], Applications={})
        self.update(publisher.CATALOG_FILES[0], Applications={APP_ID: {'AppId': APP_ID}})
        with self.assertRaisesRegex(ValueError, 'exactly match verified evidence'):
            publisher.review(self.repo, self.parent, self.commit('Unverified promotion'))

    def test_rejects_executable_catalog_file(self):
        path = publisher.CATALOG_FILES[1]
        self.update(path, Applications={APP_ID: excluded()})
        (Path(self.repo) / path).chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'regular, non-executable file'):
            publisher.review(self.repo, self.parent, self.commit('Change catalog mode'))

    def test_rejects_timestamp_only_update(self):
        self.update(publisher.CATALOG_FILES[0], UpdatedAt='2026-11-28')
        with self.assertRaisesRegex(ValueError, 'no semantic catalog changes'):
            publisher.review(self.repo, self.parent, self.commit('Touch the clock'))

    def test_rejects_invalid_application_shape_before_approval(self):
        fixtures = (
            ({'Disposition': 'Pending'}, 'application must be an object'),
            (excluded(OTHER_APP_ID), 'AppId mismatch'),
            ({'CatalogRecord': {'AppId': APP_ID}}, 'Records must be an object'),
            ({'CatalogRecord': {'AppId': APP_ID, 'Records': {'Discovery///': {}}}}, 'Attributes must be an object'),
            (dict(excluded(), Evidence='unsupported'), 'Invalid Evidence field'),
        )
        for row, error in fixtures:
            with self.subTest(error=error):
                self.git('reset', '--hard', self.parent)
                self.update(publisher.CATALOG_FILES[1], Applications={APP_ID: row})
                with self.assertRaisesRegex(ValueError, error):
                    publisher.review(self.repo, self.parent, self.commit('Invalid application'))

    def test_rejects_incomplete_verified_evidence(self):
        self.update(publisher.CATALOG_FILES[1], Applications={})
        self.update(publisher.CATALOG_FILES[0], Applications={APP_ID: application()})
        self.update(publisher.CATALOG_FILES[2], Applications={APP_ID: {'EvidenceSource': 'fixture'}})
        with self.assertRaisesRegex(ValueError, 'requires nonempty ObservedAtUtc'):
            publisher.review(self.repo, self.parent, self.commit('Incomplete evidence'))

    def test_rejects_malformed_fields_consumed_by_search(self):
        fixtures = (
            ({'LastSeenAt': False}, {}, 'Invalid LastSeenAt field'),
            ({}, {'SourceClaims': {}}, 'Invalid SourceClaims field'),
            ({}, {'SourceClaims': [False]}, 'SourceClaims entries'),
            ({}, {'SourceClaims': [{'Name': 7}]}, 'Invalid Name field'),
            ({}, {'SourceClaims': [{'Grants': [{'Scopes': [7]}]}]}, 'Scopes entries'),
            ({}, {'MetadataConflicts': [{'Field': 'Name'}]}, 'Invalid MetadataConflicts entry'),
        )
        for fields, attributes, error in fixtures:
            with self.subTest(error=error):
                self.git('reset', '--hard', self.parent)
                row = excluded()
                row['CatalogRecord']['Records']['Discovery///'] = dict(fields, Attributes=attributes)
                self.update(publisher.CATALOG_FILES[1], Applications={APP_ID: row})
                with self.assertRaisesRegex(ValueError, error):
                    publisher.review(self.repo, self.parent, self.commit('Invalid metadata'))

    def test_decodes_each_pinned_blob_once(self):
        candidate, _ = self.candidate()
        with patch.object(publisher.json, 'loads', wraps=json.loads) as decode:
            publisher.review(self.repo, self.parent, candidate)
        self.assertEqual(decode.call_count, 2 * len(publisher.CATALOG_FILES))

    def test_rejects_json_outside_native_parser_limits(self):
        path = publisher.CATALOG_FILES[1]
        fixtures = (
            (json.dumps({'Applications': {}}).encode('utf-16'), 'invalid catalog JSON'),
            (b'{"Extra": NaN}', 'invalid catalog JSON'),
            (json.dumps({'Format': 'TokenForgeNonVerifiedApplications', 'SchemaVersion': 1,
                         'Applications': {}, 'Extra': json.loads('[' * 64 + 'null' + ']' * 64)}).encode(),
             'native reader depth limit'),
        )
        for data, error in fixtures:
            with self.subTest(error=error):
                self.git('reset', '--hard', self.parent)
                (Path(self.repo) / path).write_bytes(data)
                with self.assertRaisesRegex(ValueError, error):
                    publisher.review(self.repo, self.parent, self.commit('Incompatible JSON'))

    @unittest.skipUnless(NATIVE, 'Set TOKENFORGE_TEST_NATIVE to a trusted Linux TokenForge binary')
    def test_reviewed_candidate_loads_in_native_reader(self):
        self.update(publisher.CATALOG_FILES[0], Applications={APP_ID: application()})
        self.update(publisher.CATALOG_FILES[1], Applications={OTHER_APP_ID: excluded(OTHER_APP_ID)})
        self.update(publisher.CATALOG_FILES[2], Applications={APP_ID: {
            'EvidenceSource': 'Fixture lookup', 'ObservedAtUtc': '2026-12-11T00:00:00Z',
        }})
        candidate = self.commit('Add verified and non-verified applications')
        receipt = json.loads(publisher.review(self.repo, self.parent, candidate))
        snapshot = Path(self.enterContext(tempfile.TemporaryDirectory()))
        catalog = publisher.OfflineCatalog(self.repo, candidate)
        for path in publisher.CATALOG_FILES:
            raw = catalog._read('cat-file', 'blob', f'{candidate}:{path}')
            self.assertEqual(hashlib.sha256(raw).hexdigest(), receipt['sha256'][path])
            (snapshot / path).write_bytes(raw)
        result = subprocess.run([NATIVE, 'catalog', 'check', '--snapshot', snapshot, '--revision', candidate],
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        checked = json.loads(result.stdout)
        self.assertEqual(checked['CatalogRevision'], candidate)
        self.assertEqual(checked['VerifiedApplicationCount'], 1)
        self.assertEqual(checked['NonVerifiedApplicationCount'], 1)


if __name__ == '__main__':
    unittest.main()
