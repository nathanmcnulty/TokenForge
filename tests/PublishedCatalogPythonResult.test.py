"""Check the Python catalog result parser without a native executable."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python" / "src"))

from tokenforge_catalog import CatalogResultError, PublishedCatalog


REVISION = "a" * 40


class CatalogResultTests(unittest.TestCase):
    def setUp(self):
        self.catalog = PublishedCatalog("snapshot", REVISION, executable="tokenforge")
        self.envelope = {
            "SchemaVersion": 1,
            "CatalogRevision": REVISION,
            "Count": 1,
            "Applications": [{"DisplayName": "Café 東京", "Scores": [0, -1.25], "MatchingEvidence": []}],
        }

    def query(self, stdout, **options):
        with patch("tokenforge_catalog.subprocess.run") as run:
            run.return_value.stdout = stdout
            return self.catalog.search(**options)

    def test_pages_require_consistent_metadata(self):
        page = dict(self.envelope, Count=3, PageSize=1, Offset=1, NextOffset=2)
        self.assertEqual(self.query(json.dumps(page).encode(), page_size=1, offset=1), page)
        for change in (dict(Count=1), dict(Offset=True), dict(PageSize=True),
                       dict(NextOffset=3), dict(Applications=[])):
            with self.subTest(change=change), self.assertRaisesRegex(CatalogResultError, "Invalid catalog page"):
                self.query(json.dumps(dict(page, **change)).encode(), page_size=1, offset=1)
        empty = dict(page, PageSize=25, Offset=9, NextOffset=None, Applications=[])
        self.assertEqual(self.query(json.dumps(empty).encode(), offset=9), empty)

    def test_valid_result_preserves_unicode_and_numbers(self):
        stdout = json.dumps(self.envelope, ensure_ascii=False).encode("utf-8")
        self.assertEqual(self.query(stdout), self.envelope)

    def test_requires_requested_projection(self):
        compact = dict(self.envelope, Applications=[{"MatchedNames": ["Synthetic"]}])
        self.assertEqual(self.query(json.dumps(compact).encode(), projection="compact"), compact)
        for projection, row in (
            ("compact", {"MatchingEvidence": []}),
            ("full", {"MatchedNames": []}),
            ("full", {"MatchingEvidence": [], "MatchedNames": []}),
            ("compact", {}),
            ("compact", {"MatchedNames": "Synthetic"}),
        ):
            with self.subTest(projection=projection, row=row):
                with self.assertRaisesRegex(CatalogResultError, "Invalid catalog result projection"):
                    self.query(json.dumps(dict(self.envelope, Applications=[row])).encode(), projection=projection)

    def test_rejects_duplicate_properties_and_nonstandard_numbers(self):
        envelope = json.dumps(self.envelope)
        cases = {
            "duplicate envelope property": '{"Count": 1, ' + envelope[1:],
            "duplicate nested property": envelope[:-1] + ', "Extra": [{"Key": 1, "Key": 2}]}',
        }
        for constant in ("NaN", "Infinity", "-Infinity"):
            cases[f"{constant} in envelope"] = envelope[:-1] + f', "Extra": {constant}' + "}"
            cases[f"{constant} in nested array"] = (
                envelope[:-1] + f', "Extra": [{{"Values": [{constant}]}}]' + "}"
            )
        for name, stdout in cases.items():
            with self.subTest(name=name):
                with self.assertRaisesRegex(CatalogResultError, "^Invalid catalog result JSON$"):
                    self.query(stdout.encode("utf-8"))


if __name__ == "__main__":
    unittest.main()
