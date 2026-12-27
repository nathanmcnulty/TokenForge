"""Replay the December 2026 public receipts from a full clone, offline."""

from collections import Counter
import gzip
from hashlib import sha256
from importlib import import_module
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
stage = import_module('Stage-TokenForgePublicCatalogUpdate')
gate = import_module('Test-TokenForgeCatalogQuality')
review = stage.reviewer
DATA = ROOT / 'evidence/catalog/afa726d'
PARENT = 'd897aaee88f294969514a137b374a8b9f281eae4'
CATALOG = 'afa726d53db76b551ceb9a2ad87e7e4b0b19c9d4'
DAY = '2026-12-27'


class Recovery(unittest.TestCase):
    def test_signed_dates_and_source_gaps(self):
        raw = (DATA / 'reviewed.json').read_bytes()
        document = review.decode(raw)
        signers = DATA / 'allowed-signers'
        self.assertEqual(sha256(signers.read_bytes()).hexdigest(),
                         'bd52c476c916d7c030e11c0e191c22d9e98f38e92ac22dcec4d310a9cf03c699')
        review.verify_signature(raw, (DATA / 'reviewed.json.sig').read_bytes(), document['issuer'], signers)
        records = review.read_reviewed(document, 151)
        self.assertEqual(len(records), 6)
        apps = {record['appId'] for record in records.values()}
        self.assertEqual(len(apps), 3)

        with tempfile.TemporaryDirectory() as directory:
            # Write only disposable Git objects. No branches, worker state or remote access.
            repo = Path(directory)
            subprocess.run(['git', 'init', '--bare', '-q', repo], check=True)
            base = stage.publisher.PublicCatalogReview(ROOT, CATALOG)
            objects = base._read('rev-parse', '--path-format=absolute', '--git-path', 'objects').decode().strip()
            (repo / 'objects/info/alternates').write_text(objects + '\n')
            base = stage.publisher.PublicCatalogReview(repo, CATALOG)
            docs, _ = base.snapshot()
            verified, pending, ledger = [doc['Applications'] for doc in docs]
            sources = review.delta.pinned_sources(docs[1])
            captures = {key: stamp['sha256'] for key, stamp in sources.items()}
            captures['microsoftApps-376d6a1'] = 'cca3db742c70a2e9bc6b4a4ff6b08c6facd9f8308c7dd4ae582b479acffe6843'
            observations = review.decode((DATA / 'observations-2026-12-27.json').read_bytes())
            for key in ('roadtools', 'resources'):
                self.assertEqual(observations[key]['revision'], sources[key]['revision'])
            update = observations['microsoftApps']
            self.assertEqual(update['revision'], '5598986bcde64601d187cc6a54dc3bbbfed1e641')
            captures['microsoftApps-5598986'] = update['sha256']
            for name, pin in captures.items():
                path = repo / 'capture.json'
                path.write_bytes(gzip.decompress((DATA / (name + '.json.gz')).read_bytes()))
                self.assertFalse(apps & review.capture_ids(name.split('-')[0], path, pin))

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
            self.assertEqual(sha256(stage.publisher.review(repo, CATALOG, candidate)).hexdigest(),
                             '1fa1b3aada32163cf1f9fec20a8efa4e52b5c43ef04d857a3c6a2ad0a8598053')
            after = gate.evaluate(repo, PARENT, candidate, DAY)
            self.assertEqual(after['blocking'], {'MissingProvenance': 3})
            self.assertEqual(after['needsReview'], before['needsReview'])
            self.assertEqual({f['appId'] for f in after['findings'] if not f['inherited']}, apps)
            self.assertFalse(gate.evaluate(repo, CATALOG, candidate, DAY)['blocking'])


if __name__ == '__main__':
    unittest.main()
