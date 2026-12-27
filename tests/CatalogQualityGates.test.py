"""Exercise the offline quality gate against local synthetic Git objects."""

from hashlib import sha256
from importlib import import_module
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
fixture = import_module('New-TokenForgeSyntheticCatalogHistory')
GATE = SCRIPTS / 'Test-TokenForgeCatalogQuality.py'
APP, OTHER = fixture.REVIEWED, fixture.ADDITION
VERIFIED, EXCLUDED, EVIDENCE = fixture.CATALOG_PATHS
REVIEW_PINS = ('SourceSha256', 'ClaimSha256', 'CaseEvidenceSha256', 'AcceptanceSha256')


def pinned_review(day):
    return {'Classification': 'PrivateCandidate', 'ObservedOn': day,
            **{key: sha256(f'{day}/{key}'.encode()).hexdigest() for key in REVIEW_PINS}}


class CatalogQuality(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / 'catalog'
        self.env = {'HOME': str(self.root), 'PATH': os.environ['PATH'], 'GIT_CONFIG_NOSYSTEM': '1',
                    'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_ALLOW_PROTOCOL': ''}
        pins = fixture.generate(self.repo)['commits']
        self.git('checkout', '-q', '--detach', pins['promoted'])
        self.docs = {name: json.loads((self.repo / name).read_bytes()) for name in fixture.CATALOG_PATHS}
        self.verified = self.docs[VERIFIED]['Applications']
        self.evidence = self.docs[EVIDENCE]['Applications']
        self.record = self.verified[APP]['Records']['Discovery///']
        self.claims = self.record['Attributes']['SourceClaims']
        self.stamps = self.docs[EXCLUDED]['Upstream']
        # A clean baseline with two verified apps, an active admission, a
        # resolved historical conflict and a current explicit false.
        self.unknown = self.docs[EXCLUDED]['Applications'].pop(fixture.UNKNOWN)
        for stamp in self.stamps:
            stamp['checkedAt'] = '2026-01-05'
        self.claims[0]['PublicClient'] = False
        self.evidence[APP]['SignInAudienceReview'] = pinned_review('2026-01-05')
        self.evidence[APP]['SignInAudienceReviewHistory'][0]['Review'] = pinned_review('2025-12-15')
        self.base = self.commit()

    def git(self, *args):
        return subprocess.check_output(['git', '-C', self.repo, '-c', 'user.name=Fixture',
                                        '-c', 'user.email=test@example.invalid', *args],
                                       text=True, env=self.env, timeout=15).strip()

    def commit(self, raw=None):
        for name, doc in self.docs.items():
            (self.repo / name).write_text(raw if name == VERIFIED and raw else json.dumps(doc))
        self.git('commit', '-qam', 'Synthetic variation')
        return self.git('rev-parse', 'HEAD')

    def gate(self, candidate, expected=1, *, baseline=None, as_of='2026-01-06', days=3, reviews=None):
        args = [sys.executable, '-B', GATE, '--catalog-repo', self.repo, '--baseline', baseline or self.base,
                '--candidate', candidate, '--as-of', as_of, '--max-age-days', str(days)]
        if reviews is not None:
            path = self.root / 'exceptions.json'
            path.write_text(reviews if isinstance(reviews, str) else json.dumps(reviews))
            args.extend(['--exceptions', path])
        result = subprocess.run(args, env=self.env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, expected, result.stderr + result.stdout[:1000])
        for private in ('canary', 'Synthetic', 'AzureAD', 'https:', str(self.root), 'Traceback'):
            self.assertNotIn(private, result.stderr + result.stdout)
        if expected == 2:
            self.assertEqual(result.stdout, '')
            self.assertTrue(result.stderr)
            return {}
        self.assertEqual(result.stderr, '')
        report = json.loads(result.stdout)
        self.assertEqual(report['format'], 'TokenForgeCatalogQuality')
        self.assertEqual(report['schemaVersion'], 1)
        self.assertIs(report['passed'], expected == 0)
        self.assertIs(report['noNewBlockers'], not report['blocking'])
        self.assertEqual(bool(report['findings']), expected == 1)
        total = sum(report['blocking'].values()) + sum(report['needsReview'].values())
        self.assertEqual(len(report['findings']), total)
        return report

    def findings(self, pin, **options):
        return {(row.get('appId', row.get('source')), row['code'], row['field'])
                for row in self.gate(pin, **options)['findings']}

    def test_repeated_pins_ignore_worktree_and_clock(self):
        (self.repo / VERIFIED).write_text('canary')
        report = self.gate(self.base, 0)
        self.assertEqual(report, self.gate(self.base, 0))
        self.assertEqual(report['asOf'], '2026-01-06T23:59:59.9999999Z')
        before, after = report['snapshots']
        self.assertEqual(before, after)
        self.assertEqual(before['freshness']['discovery.Fresh'], 2)
        self.assertEqual(before['coverage']['PublicClient'], 1)
        self.assertEqual(before['sourceCounts']['microsoftApps'], {'published': 0, 'retained': 0})
        older = self.gate(self.base, 0, days=2)['snapshots'][0]['freshness']
        self.assertEqual((older['discovery.Stale'], older['discovery.Fresh']), (1, 1))

    def test_newer_observation_and_historical_disagreement(self):
        self.evidence[APP].update(OwnerOutsideTargetTenant=False, ObservedAtUtc='2026-01-06')
        self.record['LastSeenAt'] = '2026-01-06T12:00:00Z'
        for claim in self.claims:
            claim['Name'] = 'canary'
        self.gate(self.commit(), 0)

    def test_field_and_record_churn(self):
        self.claims[0]['PublicClient'] = None
        self.evidence[OTHER]['OwnerOutsideTargetTenant'] = False
        del self.evidence[APP]['OwnerOutsideTargetTenant']
        pin = self.commit()
        report = self.gate(pin)
        self.assertEqual([s['coverage']['OwnerOutsideTargetTenant'] for s in report['snapshots']], [1, 1])
        self.assertEqual({(f['appId'], f['field']) for f in report['findings']},
                         {(APP, 'PublicClient'), (APP, 'roadtools.PublicClient'), (APP, 'OwnerOutsideTargetTenant')})
        row = self.verified.pop(APP)
        row['AppId'] = self.record['Attributes']['AppId'] = fixture.UNKNOWN
        self.record['PreviousVersions'] = []
        self.verified[fixture.UNKNOWN] = row
        self.evidence[fixture.UNKNOWN] = self.evidence.pop(APP)
        self.assertIn((APP, 'Removed', 'Application'), self.findings(self.commit()))

    def test_receipt_review_must_match_current_application_value_and_ids(self):
        row = self.evidence[APP]
        ids = ['b' * 64]
        row['AudienceReviewedEvidenceIds'] = ids
        bound = dict(AppId=APP, Value=row['SignInAudience'], EvidenceIds=ids, ObservedOn='2026-01-05')
        for field, wrong in [('AppId', OTHER), ('Value', 'PersonalMicrosoftAccount'), ('EvidenceIds', ['a' * 64])]:
            with self.subTest(field=field):
                row['SignInAudienceReview'] = {**bound, field: wrong}
                self.gate(self.commit(), expected=2)
        row['SignInAudienceReview'] = bound
        del row['AudienceReviewedEvidenceIds']
        self.gate(self.commit(), expected=2)

    def test_new_record_without_claims_or_audience_date(self):
        self.docs[EXCLUDED]['Applications'][fixture.UNKNOWN] = self.unknown
        self.unknown['CatalogRecord']['Records']['Discovery///']['LastSeenAt'] = '2025-01-01'
        self.unknown['Evidence'] = {'EvidenceSource': 'canary', 'ObservedAtUtc': '2026-01-06',
                                    'SignInAudience': 'AzureADMyOrg', 'AudienceReviewedEvidenceIds': ['b' * 64]}
        report = self.gate(self.commit())
        self.assertEqual({(f['code'], f['field']) for f in report['findings']},
                         {('NewStale', 'discovery'), ('MissingProvenance', 'SourceClaims'),
                          ('MissingDate', 'audienceReview')})
        self.assertFalse(any('issueSha256' in f for f in report['findings']))

    def test_promotion_and_demotion_preserve_identity(self):
        row = self.verified.pop(APP)
        self.docs[EXCLUDED]['Applications'][APP] = {'CatalogRecord': row, 'Evidence': self.evidence.pop(APP)}
        pending = self.commit()
        self.assertEqual(self.findings(pending), {(APP, 'CoverageLost', 'Verified')})
        self.gate(self.base, 0, baseline=pending)

    def test_older_within_bucket_future_and_undated_replacement(self):
        self.evidence[APP].update(ObservedAtUtc='2026-01-03', AudienceReviewedEvidenceIds=['e' * 64])
        self.record['LastSeenAt'] = '2026-01-06T12:00:00.0000001+00:00'
        self.stamps[0]['checkedAt'] = '2026-01-04'
        lost = {(APP, 'CoverageLost', 'SignInAudienceReview.' + key) for key in REVIEW_PINS}
        self.assertEqual(self.findings(self.commit(), as_of='2026-01-06T12:00:00Z'), lost |
                         {(APP, 'Older', 'evidence'), (APP, 'Future', 'discovery'),
                          (APP, 'MissingDate', 'audienceReview'), ('roadtools', 'Older', 'checkedAt')})

    def test_each_bound_audience_pin_is_independent_coverage(self):
        row = self.evidence[APP]
        full = row['SignInAudienceReview']
        for removed in [(key,) for key in REVIEW_PINS] + [REVIEW_PINS]:
            with self.subTest(removed=removed):
                row['SignInAudienceReview'] = {k: v for k, v in full.items() if k not in removed}
                lost = {(APP, 'CoverageLost', 'SignInAudienceReview.' + key) for key in removed}
                self.assertEqual(self.findings(self.commit()), lost | {(APP, 'MissingProvenance', 'SignInAudience')})
        row['SourceUrl'] = 'https://example.org:443/lookup'
        self.assertEqual(self.findings(self.commit()),
                         {(APP, 'CoverageLost', 'SignInAudienceReview.' + key) for key in REVIEW_PINS})
        row['SignInAudienceReview']['SourceSha256'] = 'canary'
        self.gate(self.commit(), 2)

    def test_date_alone_is_an_inherited_gap_until_attributed(self):
        row = self.evidence[APP]
        row['SignInAudienceReview'] = {'ObservedOn': '2026-01-05'}
        self.base = self.commit()
        report = self.gate(self.base)
        self.assertTrue(report['noNewBlockers'])
        self.assertEqual(report['needsReview'], {'MissingProvenance': 1})
        self.assertIn('issueSha256', report['findings'][0])
        row['ObservedAtUtc'] = '2026-01-06'
        inherited = self.gate(self.commit())
        self.assertEqual(inherited['needsReview'], {'MissingProvenance': 1})
        self.assertNotIn('issueSha256', inherited['findings'][0])
        row['SignInAudienceReview'] = pinned_review('2026-01-06')
        self.gate(self.commit(), 0)

    def test_invalid_source_ports_fail_closed(self):
        row = self.evidence[APP]
        row['SourceUrl'] = 'https://example.org:65535/lookup'
        self.gate(self.commit(), 0)
        for target, key in ((row, 'SourceUrl'), (self.claims[0], 'Location')):
            original = target[key]
            for port in ('bogus', '65536', '-1', '', '0'):
                with self.subTest(field=key, port=port):
                    target[key] = f'https://example.org:{port}/lookup'
                    self.gate(self.commit(), 2)
            target[key] = original

    def test_bad_provenance_and_addition_drift(self):
        self.claims[0].pop('Evidence')
        del self.evidence[OTHER]['ReviewedEvidenceIds']
        self.docs[EXCLUDED]['PublicAdditions'] = {}
        self.stamps[1]['currentIdCount'] = 1
        self.stamps[2]['currentIdCount'] = 999
        self.stamps[2]['sha256'] = 'f' * 64
        self.assertEqual(self.findings(self.commit()),
                         {(APP, 'MissingProvenance', 'ClaimOrigin'), (OTHER, 'AdmissionChanged', 'microsoftApps'),
                          (OTHER, 'CoverageLost', 'ReviewedEvidenceIds'), ('resources', 'CaptureChanged', 'sha256'),
                          ('resources', 'CountMismatch', 'currentIdCount')})

    def test_loss_of_one_source_is_visible_with_unchanged_field_totals(self):
        self.claims[0]['Name'] = APP
        self.assertEqual(self.findings(self.commit()), {(APP, 'CoverageLost', 'roadtools.Name')})

    def test_index_recovery_and_full_reconciliation(self):
        pending = self.docs[EXCLUDED]['Applications']
        row = self.verified.pop(OTHER)
        del self.evidence[OTHER]
        pin = self.docs[EXCLUDED].pop('PublicAdditions')[OTHER]
        pending[OTHER] = {'CatalogRecord': row, 'Evidence': {
            'EvidenceSource': 'PublishedEntraDocs', 'ObservedAtUtc': '2026-01-05',
            'PublicSourceRevision': pin['revision'], 'PublicCaptureSha256': pin['sha256']}}
        legacy = self.commit()
        self.gate(self.base, 0, baseline=legacy)
        # The original index becomes inactive after the capture is replaced.
        self.docs[EXCLUDED]['PublicAdditions'] = {OTHER: pin}
        self.stamps[1].update(revision='a' * 40, sha256='b' * 64, currentIdCount=1)
        self.gate(self.commit(), 0, baseline=legacy)

    def test_cross_pin_collision_and_current_disagreement(self):
        self.evidence[APP].update(OwnerOutsideTargetTenant=False)
        self.claims[1].update(Name='canary', IsResourceCandidate=False)
        self.assertEqual(self.findings(self.commit()),
                         {(APP, 'Contradiction', 'Name'), (APP, 'Contradiction', 'IsResourceCandidate'),
                          (APP, 'SameTimeChange', 'OwnerOutsideTargetTenant')})

    def historical(self):
        self.claims[1]['Name'] = 'canary'
        self.base = self.commit()
        self.evidence[OTHER]['ObservedAtUtc'] = '2026-01-06'
        pin = self.commit()
        report = self.gate(pin)
        issue, = report['findings']
        self.assertEqual(report['needsReview'], {'Contradiction': 1})
        self.assertEqual(issue['code'], 'Contradiction')
        reviews = {'format': 'TokenForgeCatalogQualityExceptions', 'schemaVersion': 1,
                   'baseline': self.base, 'candidate': pin, 'asOf': report['asOf'], 'maxAgeDays': 3,
                   'exceptions': [{'issueSha256': issue['issueSha256'], 'expiresOn': '2026-01-06',
                                   'justification': 'canary reviewed name disagreement'}]}
        return pin, reviews

    def test_only_unchanged_historical_facts_can_be_approved(self):
        pin, reviews = self.historical()
        report = self.gate(pin, 0, reviews=reviews)
        self.assertEqual(report['exceptionsSha256'], sha256(json.dumps(reviews).encode()).hexdigest())
        self.assertEqual(report['reviewed'][0]['appId'], APP)
        # Same AppId, date, origins, variant count and stored content hash.
        self.claims[1]['Name'] = 'canary replacement'
        changed = self.commit()
        report = self.gate(changed)
        self.assertEqual(report['blocking'], {'Contradiction': 1})
        self.assertNotIn('issueSha256', report['findings'][0])
        self.gate(changed, 2, reviews=dict(reviews, candidate=changed))
        self.claims[1]['Name'] = self.claims[0]['Name']
        resolved = self.commit()
        self.gate(resolved, 0)
        self.gate(resolved, 2, reviews=dict(reviews, candidate=resolved))

    def test_unrelated_evidence_preserves_classification_but_invalidates_approval(self):
        _, reviews = self.historical()
        self.evidence[APP]['ObservedAtUtc'] = '2026-01-06'
        changed = self.commit()
        report = self.gate(changed)
        self.assertTrue(report['noNewBlockers'])
        self.assertFalse(report['passed'])
        self.assertEqual(report['needsReview'], {'Contradiction': 1})
        self.assertEqual(report['findings'], [
            {'appId': APP, 'code': 'Contradiction', 'field': 'Name', 'inherited': True}])
        self.gate(changed, 2, reviews=reviews)
        self.gate(changed, 2, reviews=dict(reviews, candidate=changed))
        self.claims[0]['PublicClient'] = True
        mixed = self.gate(self.commit())
        self.assertEqual(mixed['blocking'], {'SameTimeChange': 1})
        self.assertEqual(mixed['needsReview'], {'Contradiction': 1})

    def test_same_variants_require_same_event_and_attribution(self):
        self.historical()
        self.claims.reverse()
        self.assertTrue(self.gate(self.commit())['noNewBlockers'])
        a, b = self.claims
        a['Name'], b['Name'] = b['Name'], a['Name']
        self.assertEqual(self.gate(self.commit())['blocking'], {'Contradiction': 1})
        a['Name'], b['Name'] = b['Name'], a['Name']
        a['SourceName'] = 'canary reassigned'
        self.assertEqual(self.gate(self.commit())['blocking'], {'Contradiction': 1})
        a['SourceName'] = a['Location']
        self.record['LastSeenAt'] = '2026-01-05'
        self.assertEqual(self.gate(self.commit())['blocking'], {'Contradiction': 1})

    def test_audience_conflict_compares_only_the_competing_reviews(self):
        row = self.evidence[APP]
        review = row['SignInAudienceReviewHistory'][0]['Review']
        review['ObservedOn'] = '2026-01-05'
        self.base = self.commit()
        row['ObservedAtUtc'] = '2026-01-06'
        self.assertEqual(self.gate(self.commit())['needsReview'], {'Contradiction': 1})
        review['SourceSha256'] = 'f' * 64
        self.assertEqual(self.gate(self.commit())['blocking'], {'Contradiction': 1})

    def test_inherited_conflict_does_not_mask_a_rewritten_earlier_event(self):
        self.historical()
        earlier = self.record['PreviousVersions'][0]['Attributes']['SourceClaims']
        earlier[0]['Name'] = 'canary historical revision'
        report = self.gate(self.commit())
        self.assertEqual(report['blocking'], {'SameTimeChange': 1})
        self.assertEqual(report['needsReview'], {'Contradiction': 1})

    def test_missing_provenance_tracks_only_related_claims(self):
        del self.claims[0]['Evidence']
        self.base = self.commit()
        self.evidence[APP]['ObservedAtUtc'] = '2026-01-06'
        self.assertEqual(self.gate(self.commit())['needsReview'], {'MissingProvenance': 1})
        self.claims[0]['SourceName'] = 'canary reassigned'
        self.assertEqual(self.gate(self.commit())['blocking'], {'MissingProvenance': 1})

    def test_missing_audience_date_tracks_attribution_separately(self):
        row = self.evidence[APP]
        row['AudienceReviewedEvidenceIds'] = ['a' * 64]
        self.base = self.commit()
        row['ObservedAtUtc'] = '2026-01-06'
        self.assertEqual(self.gate(self.commit())['needsReview'], {'MissingDate': 1})
        row['AudienceReviewedEvidenceIds'] = ['b' * 64]
        self.assertEqual(self.gate(self.commit())['blocking'], {'MissingDate': 1})

    def test_invalid_reviews(self):
        pin, reviews = self.historical()
        entry, = reviews['exceptions']
        for invalid in (dict(reviews, schemaVersion=True), dict(reviews, extra=True),
                        dict(reviews, baseline=pin), dict(reviews, exceptions=[entry, entry]),
                        '{"canary":1,"canary":2}', 'NaN', '[]'):
            self.gate(pin, 2, reviews=invalid)
        for edit in (dict(expiresOn='2026-01-05'), dict(expiresOn='2026-02-30'), dict(justification='  '),
                     dict(issueSha256='a' * 64), dict(issueSha256='*'), dict(extra='canary')):
            self.gate(pin, 2, reviews=dict(reviews, exceptions=[dict(entry, **edit)]))
        self.gate(pin, 2, reviews=reviews, days=2)
        self.gate(pin, 2, reviews=reviews, as_of='2026-01-05')
        self.stamps[0]['revision'] = 'b' * 40
        changed = self.commit()
        self.assertEqual(self.gate(changed)['blocking'], {'Contradiction': 1})
        self.gate(changed, 2, reviews=dict(reviews, candidate=changed))

    def test_invalid_pins_policy_and_snapshots(self):
        for pin in ('HEAD', '0' * 40, self.base[:8], self.git('rev-parse', 'HEAD^{tree}')):
            self.gate(pin, 2)
        self.gate(self.base, 2, baseline='canary')
        self.gate(self.base, 2, days=-1)
        self.gate(self.base, 2, as_of='2026-02-31')
        for raw in ('{"canary":1,"canary":2}', 'NaN', '{}'):
            self.gate(self.commit(raw), 2)
        self.claims[0]['PublicClient'] = 0
        self.gate(self.commit(), 2)
        self.claims[0]['PublicClient'] = False
        self.evidence[APP]['AudienceReviewedEvidenceIds'] = 'canary'
        self.gate(self.commit(), 2)
        del self.evidence[APP]['AudienceReviewedEvidenceIds']
        self.stamps[0]['currentIdCount'] = True
        self.gate(self.commit(), 2)
        self.stamps[0]['currentIdCount'] = 1
        self.docs[EXCLUDED]['PublicAdditions'][OTHER]['claimsSha256'] = 'a' * 64
        self.gate(self.commit(), 2)


if __name__ == '__main__':
    unittest.main()
