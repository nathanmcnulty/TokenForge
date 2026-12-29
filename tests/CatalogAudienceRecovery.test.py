"""Replay the December 2026 public receipts from a full clone, offline."""

from collections import Counter, defaultdict
from copy import deepcopy
import csv
import gzip
import json
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from tokenforge_lib import catalog_diff, catalog_promotion as stage, catalog_quality_gate as gate
from tokenforge_lib.appid_review_inputs import read_reviewed, verify_signature
from tokenforge_lib.catalog_publication import publication_quality, review
from tokenforge_lib.catalog_quality import PublicCatalogReview
from tokenforge_lib.json_io import sha256_bytes
from tokenforge_catalog_candidate import compact_json
from tokenforge_offline_catalog import decode
from tokenforge_public_membership import capture_ids
DATA = ROOT / 'evidence/catalog/afa726d'
PARENT = 'd897aaee88f294969514a137b374a8b9f281eae4'
FIRST = 'ec3d72d75241c69bb9ca46528b32a1e7fd2a0b62'
PUBLISHED = '1bd8e76cf9d9d38d63063b9995d859c2d3d55810'
CATALOG = 'afa726d53db76b551ceb9a2ad87e7e4b0b19c9d4'
DAY = '2026-12-27'


class Recovery(unittest.TestCase):
    def test_discovery_followup(self):
        docs, _ = PublicCatalogReview(ROOT, PUBLISHED).snapshot()
        report = gate.evaluate(ROOT, PUBLISHED, PUBLISHED, '2026-12-29')
        gaps = {r['appId'] for r in report['findings']
                if r['code'] == 'MissingProvenance' and r['field'] == 'SourceClaims'}
        self.assertEqual(len(gaps), 30)
        observations = decode((DATA / 'observations-2026-12-29.json').read_bytes())
        sources = catalog_diff.pinned_sources(docs[1])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.json'
            for key in ('roadtools', 'resources'):
                self.assertEqual(observations[key]['revision'], sources[key]['revision'])
                path.write_bytes(gzip.decompress((DATA / (key + '.json.gz')).read_bytes()))
                self.assertFalse(gaps & capture_ids(key, path, sources[key]['sha256']))

            # Preserve just the inserted row. Verify the entire reconstructed file.
            previous = decode((DATA / 'observations-2026-12-27.json').read_bytes())
            path.write_bytes(gzip.decompress((DATA / 'microsoftApps-5598986.json.gz').read_bytes()))
            prior = capture_ids('microsoftApps', path, previous['microsoftApps']['sha256'])
            self.assertFalse(gaps & prior)
            rows = decode(path.read_bytes())
            change = decode((DATA / 'microsoftApps-e75753f-insert.json').read_bytes())
            rows.insert(change['index'], change['row'])
            path.write_bytes((json.dumps(rows, indent=2, ensure_ascii=False) + '\n').encode())
            stamp = observations['microsoftApps']
            self.assertEqual(stamp['revision'], 'e75753f80da663631681955d2260b226d8e72d88')
            current = capture_ids('microsoftApps', path, stamp['sha256'])
            app = '9b975845-388f-4429-889e-eab1ef63949c'
            self.assertEqual(current, prior | {app})
            self.assertEqual(gaps & current, {app})
            attrs = docs[0]['Applications'][app]['Records']['Discovery///']['Attributes']
            self.assertEqual(change['row']['AppOwnerOrganizationId'], attrs['OwnerTenantId'])
            self.assertEqual(change['row']['Source'], 'Graph')
            self.check_discovery_proposal(Path(directory), docs, stamp, change['row'], report)

    def check_discovery_proposal(self, repo, docs, stamp, source, prior):
        """Rebuild the one-record proposal without changing the published source inventory."""
        base = disposable_catalog(repo, PUBLISHED)
        app = source['AppId']
        row = docs[0]['Applications'][app]
        discovery = row['Records']['Discovery///']
        attrs = discovery['Attributes']
        self.assertFalse(attrs.get('SourceClaims'))
        self.assertFalse(discovery['Sources'])
        previous = {k: deepcopy(discovery[k]) for k in ('Attributes', 'Sources', 'ContentSha256', 'LastSeenAt')}
        previous['FirstSeenAt'] = discovery['CurrentVersionFirstSeenAt']
        discovery['PreviousVersions'].append(previous)

        # The rolling URL would associate this observation with the November baseline.
        url = f"https://raw.githubusercontent.com/merill/microsoft-info/{stamp['revision']}/_info/MicrosoftApps.json"
        claim = dict(SourceName=url, Location=url, Evidence='PublishedGraph', Name=source['AppDisplayName'],
                     OwnerTenantId=source['AppOwnerOrganizationId'], IsResourceCandidate=False)
        attrs.update(Name=claim['Name'], SourceClaims=[claim], IsResourceCandidate=claim['IsResourceCandidate'])
        discovery['Sources'] = [dict(Evidence=claim['Evidence'], Location=url, Name=url)]
        discovery['ContentSha256'] = sha256_bytes(compact_json({
            'Attributes': attrs, 'Sources': discovery['Sources']}))
        row['LastSeenAt'] = discovery['CurrentVersionFirstSeenAt'] = discovery['LastSeenAt'] = stamp['checkedAt']
        candidate = stage.finish_candidate(base, docs, {0}, Counter(), stage.parse_time(stamp['checkedAt']),
                                           'Record the December 29 Agent365Observability discovery claim')
        self.assertEqual(candidate, 'c11f2015933933a129e38f4a63f1f7e622ef6c7d')
        raw = review(repo, PUBLISHED, candidate)
        self.assertEqual(raw, review(ROOT, PUBLISHED, candidate))
        self.assertEqual(sha256_bytes(raw), '62641bd73eefe450ca4d743b71596c93490bb9d4c7dc2a7275b1542aa7c73101')
        receipt = decode(raw)
        self.assertEqual(set(receipt['changes']), {'applications.json'})
        self.assertEqual(set(receipt['changes']['applications.json']['applications']), {app})
        updated = gate.evaluate(repo, PUBLISHED, candidate, '2026-12-29')
        before, after = updated['snapshots']
        self.assertEqual(before['sourceCounts'], after['sourceCounts'])
        self.assertEqual(after['coverage']['microsoftApps'], before['coverage']['microsoftApps'] + 1)
        decision = publication_quality(repo, receipt)
        expected = Counter(prior['needsReview'])
        expected['MissingProvenance'] -= 1
        self.assertEqual(decision['unresolvedInherited'], expected)
        self.assertFalse(decision['blocking'])

    def check_name_review(self, ids):
        with (DATA / 'priority-names.csv').open(newline='') as stream:
            records = list(csv.DictReader(stream))
        self.assertEqual([row['appId'] for row in records], sorted(ids))
        pages = decode((DATA / 'learn-pages.json').read_bytes())
        self.assertEqual([p['number'] for p in pages], list(range(1, 82)))
        exact = defaultdict(set)
        for page in pages:
            self.assertTrue(page['url'].startswith('https://learn.microsoft.com/en-us/'))
            self.assertRegex(page['sha256'], '^[0-9a-f]{64}$')
            for pair in page['exactPairs']:
                self.assertIn(pair['appId'], ids)
                self.assertIn(pair['label'], ('MicrosoftApps', 'Alternative'))
                exact[pair['appId']].add((page['number'], pair['label']))
        self.assertEqual((len(exact), sum(map(len, exact.values()))), (21, 25))
        self.assertEqual(sum(bool(row['learnPages']) for row in records), 63)
        for row in records:
            refs = set(map(int, row['learnPages'].split()))
            self.assertTrue(refs <= set(range(1, 82)))
            pairs = exact.get(row['appId'], set())
            self.assertTrue({n for n, _ in pairs} <= refs)
            self.assertEqual({label for _, label in pairs}, set(row['exactLabel'].split()))
        return {row['appId'] for row in records if row['onlyCommunitySuffix'] == '1'}

    def test_priority_names_against_preserved_sources(self):
        pins = [FIRST, PARENT, CATALOG]
        command = [sys.executable, '-B', ROOT / 'scripts/Report-TokenForgeCatalogDisagreements.py',
                   '--catalog-repo', ROOT, '--as-of', DAY + 'T09:00:00Z', '--max-age-days', '30']
        for pin in pins:
            command.extend(['--catalog-commit', pin])
        raw = subprocess.check_output(command)
        report = json.loads(raw)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'report.json'
            path.write_bytes(raw)
            flags = subprocess.check_output([sys.executable, '-IB', DATA / 'reconcile_flags.py', path])
            self.assertEqual(sha256_bytes(flags), 'c4342d03dc9beb2e23b289ff0f3ea3d488ffccb202f557d6a8eefee3b24ca3e7')
        rows = [r for r in report['disagreements'] if r['priority'] == 'P1']
        ids = {r['appId'] for r in rows}
        self.assertEqual((len(rows), len(ids)), (191, 191))
        self.assertEqual({(r['field'], r['cause']) for r in rows}, {('Name', 'DistinctLabels')})

        def capture(name):
            return decode(gzip.decompress((DATA / (name + '.json.gz')).read_bytes()))

        # Keep every assertion per ID. A repeated source row must not overwrite a second label.
        labels = defaultdict(lambda: defaultdict(set))
        for source in ('microsoftApps', 'microsoftApps-376d6a1', 'microsoftApps-5598986'):
            for item in capture(source):
                labels[item['AppId'].strip().lower()][source].add(item['AppDisplayName'])
        for item in capture('resources'):
            labels[item['resourceId'].lower()]['resources'].add(item['displayName'])
        for app, item in capture('roadtools')['apps'].items():
            labels[app.lower()]['roadtools'].add(item['name'])

        suffix_only = self.check_name_review(ids)
        self.assertEqual(len(suffix_only), 116)
        channels = Counter()
        for row in rows:
            names = labels[row['appId']]
            self.assertEqual(names['microsoftApps'], names['microsoftApps-376d6a1'])
            self.assertEqual(names['microsoftApps'], names['microsoftApps-5598986'])
            others = sorted(set(row['sources']) - {'microsoftApps'})
            channels[tuple(others)] += 1
            alternate = set().union(*(names[s] for s in others))
            self.assertEqual(len(alternate), 1)
            alternative, = alternate
            self.assertEqual(row['appId'] in suffix_only,
                             names['microsoftApps'] == {alternative + ' [Community Contributed]'})
            self.assertTrue(alternate.isdisjoint(names['microsoftApps']))
        self.assertEqual(channels, {('resources',): 135, ('roadtools',): 12,
                                    ('resources', 'roadtools'): 44})

        for pin in pins:
            docs, _ = PublicCatalogReview(ROOT, pin).snapshot()
            verified, pending = (doc['Applications'] for doc in docs[:2])
            for row in rows:
                app = row['appId']
                record = verified[app] if app in verified else pending[app]['CatalogRecord']
                claims = record['Records']['Discovery///']['Attributes']['SourceClaims']
                sources = set()
                for obs in row['observations']:
                    for origin in obs['origins']:
                        if origin['version'] != pin + '/current':
                            continue
                        source = origin['source']
                        sources.add(source)
                        self.assertTrue(origin['claims'])
                        for claim in origin['claims']:
                            self.assertEqual({claims[claim['index']]['Name']}, labels[app][source])
                self.assertEqual(sources, set(row['sources']))

    def test_signed_dates_and_source_gaps(self):
        raw = (DATA / 'reviewed.json').read_bytes()
        document = decode(raw)
        signers = DATA / 'allowed-signers'
        self.assertEqual(sha256(signers.read_bytes()).hexdigest(),
                         'bd52c476c916d7c030e11c0e191c22d9e98f38e92ac22dcec4d310a9cf03c699')
        verify_signature(raw, (DATA / 'reviewed.json.sig').read_bytes(), document['issuer'], signers)
        records = read_reviewed(document, 151)
        self.assertEqual(len(records), 6)
        apps = {record['appId'] for record in records.values()}
        self.assertEqual(len(apps), 3)

        with tempfile.TemporaryDirectory() as directory:
            # Write only disposable Git objects. No branches, worker state or remote access.
            repo = Path(directory)
            base = disposable_catalog(repo, CATALOG)
            docs, _ = base.snapshot()
            verified, pending, ledger = [doc['Applications'] for doc in docs]
            sources = catalog_diff.pinned_sources(docs[1])
            captures = {key: stamp['sha256'] for key, stamp in sources.items()}
            captures['microsoftApps-376d6a1'] = 'cca3db742c70a2e9bc6b4a4ff6b08c6facd9f8308c7dd4ae582b479acffe6843'
            observations = decode((DATA / 'observations-2026-12-27.json').read_bytes())
            for key in ('roadtools', 'resources'):
                self.assertEqual(observations[key]['revision'], sources[key]['revision'])
            update = observations['microsoftApps']
            self.assertEqual(update['revision'], '5598986bcde64601d187cc6a54dc3bbbfed1e641')
            captures['microsoftApps-5598986'] = update['sha256']
            for name, pin in captures.items():
                path = repo / 'capture.json'
                path.write_bytes(gzip.decompress((DATA / (name + '.json.gz')).read_bytes()))
                self.assertFalse(apps & capture_ids(name.split('-')[0], path, pin))

            before = gate.evaluate(repo, PARENT, CATALOG, DAY)
            self.assertEqual(before['blocking'], {'MissingDate': 3, 'MissingProvenance': 3})
            when = stage.parse_time(DAY + 'T09:00:00Z')
            for app in sorted(apps):
                row = ledger[app]
                key, = row['AudienceReviewedEvidenceIds']
                self.assertEqual(records[key]['audience'], row['SignInAudience'])
                case = dict(reviewState='MicrosoftOwner', activeEvidenceIds=[key])
                prior = row.copy()
                self.assertEqual(stage.apply_case(app, case, records, verified, pending, ledger, when), ({2}, None))
                self.assertEqual(row, dict(prior, SignInAudienceReview=dict(
                    AppId=app, Value=prior['SignInAudience'], ObservedOn=records[key]['observedOn'], EvidenceIds=[key])))
            candidate = stage.finish_candidate(base, docs, {2}, Counter(), when, 'Replay signed audience dates')
            # Pin the exact reviewed three-row correction for a clean-clone replay.
            replay = review(repo, CATALOG, candidate)
            self.assertEqual(replay, review(ROOT, CATALOG, PUBLISHED))
            self.assertEqual(sha256(replay).hexdigest(),
                             '1fa1b3aada32163cf1f9fec20a8efa4e52b5c43ef04d857a3c6a2ad0a8598053')
            after = gate.evaluate(repo, PARENT, candidate, DAY)
            self.assertEqual(after['blocking'], {'MissingProvenance': 3})
            self.assertEqual(after['needsReview'], before['needsReview'])
            self.assertEqual({f['appId'] for f in after['findings'] if not f['inherited']}, apps)
            self.assertFalse(gate.evaluate(repo, CATALOG, candidate, DAY)['blocking'])


def disposable_catalog(repo, pin):
    subprocess.run(['git', 'init', '--bare', '-q', repo], check=True)
    base = PublicCatalogReview(ROOT, pin)
    objects = base._read('rev-parse', '--path-format=absolute', '--git-path', 'objects').decode().strip()
    (repo / 'objects/info/alternates').write_text(objects + '\n')
    return PublicCatalogReview(repo, pin)


if __name__ == '__main__':
    unittest.main()
