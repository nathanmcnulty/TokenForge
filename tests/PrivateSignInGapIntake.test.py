import copy
import hashlib
import importlib.util
from pathlib import Path
import json
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('entra_fixture', ROOT / 'tests/EntraSignInCsv.test.py')
entra = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entra)
START, END = entra.START, entra.END
APP, RESOURCE = entra.fixtures.NEW, entra.fixtures.TARGET
SAMPLE = ROOT / 'tests/fixtures/sentinel-signin/aggregate.json'


class PrivateIntakeTests(unittest.TestCase):
    setUp = entra.EntraCsvTests.setUp
    git = entra.EntraCsvTests.git
    unchanged = entra.EntraCsvTests.unchanged
    export = entra.EntraCsvTests.export
    run_adapter = entra.EntraCsvTests.run_adapter

    def run_script(self, name, *args):
        return subprocess.run(
            ['python3', '-B', str(ROOT / 'scripts' / name), '--catalog-repo', str(self.repo),
             '--catalog-commit', self.commit, *map(str, args)], capture_output=True, text=True, timeout=10)

    def intake(self, *paths):
        return self.run_script('Import-TokenForgeSignInGapReports.py', '--since', START, '--until', END, *paths)

    def write(self, name, document):
        path = self.repo / name
        path.write_text(document if isinstance(document, str) else json.dumps(document))
        return path

    def sentinel(self, source=SAMPLE):
        result = self.run_script('Import-TokenForgeSentinelSignInAggregate.py', source)
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.write('sentinel.json', result.stdout)

    def entra(self, rows, status=0, name='entra.json'):
        result = self.run_adapter(self.export(rows, header=entra.HEADER[:3]))
        self.assertEqual(result.returncode, status, result.stderr)
        return self.write(name, result.stdout)

    def test_combines_clients_but_preserves_provenance_counts_and_resource_fields(self):
        csv = self.entra([(START, APP.upper(), RESOURCE), (START, APP, RESOURCE),
                          (START, entra.fixtures.VERIFIED, APP), (START, entra.fixtures.NONVERIFIED, APP)])
        sentinel = self.sentinel()
        replay = self.write('different-name.json', csv.read_text())
        result = self.intake(csv, sentinel, replay)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, self.intake(replay, sentinel, csv).stdout)
        batch = json.loads(result.stdout)
        csv_digest, sentinel_digest = (hashlib.sha256(p.read_bytes()).hexdigest() for p in (csv, sentinel))
        self.assertEqual({row['ReportSha256']: row['DuplicateCopiesIgnored'] for row in batch['Inputs']},
                         {csv_digest: 1, sentinel_digest: 0})
        self.assertEqual([(case['AppId'], case['Disposition']) for case in batch['Cases']], [(APP, 'Pending')])
        self.assertCountEqual(batch['Cases'][0]['Observations'], [
            {'ReportSha256': csv_digest, 'SourceField': 'Application ID', 'Count': 2},
            {'ReportSha256': sentinel_digest, 'SourceField': 'AppId',
             'Table': 'AADNonInteractiveUserSignInLogs', 'Count': 4},
            {'ReportSha256': sentinel_digest, 'SourceField': 'AppId',
             'Table': 'AADServicePrincipalSignInLogs', 'Count': 1},
        ])
        resources = {row['Identifier']: row['Observations'] for row in batch['ObservedResources']}
        self.assertEqual({row['SourceField'] for row in resources[RESOURCE]}, {'Resource ID', 'ResourceIdentity'})
        self.assertEqual([row['SourceField'] for row in resources[APP]], ['Resource ID'])
        self.unchanged()

    def test_distinguishes_empty_capped_unavailable_and_omitted_inputs(self):
        empty = self.entra([], name='empty.json')
        capped = self.entra([(START, APP, RESOURCE)] * 100_000, status=2)
        aggregate = json.loads(SAMPLE.read_bytes())
        aggregate['Tables'] = [
            {'Table': 'SigninLogs', 'State': 'Supplied', 'Rows': []},
            {'Table': 'AADManagedIdentitySignInLogs', 'State': 'Unavailable', 'Rows': []},
        ]
        sentinel = self.sentinel(self.write('aggregate.json', aggregate))
        receipt = {'ExportKind': 'ManagedIdentity', 'Since': START, 'UntilExclusive': END, 'State': 'Unavailable'}
        result = self.intake(empty, capped, sentinel, '--entra-no-file-receipts', self.write('no-file.json', [receipt]))
        self.assertEqual(result.returncode, 0, result.stderr)
        batch = json.loads(result.stdout)
        inputs = batch['Inputs']
        self.assertEqual({(r['InputState'], r['RowCapReached']) for r in inputs if 'ExportKind' in r},
                         {('SuppliedEmpty', False), ('Supplied', True)})
        tables = next(r['Tables'] for r in inputs if 'Tables' in r)
        self.assertEqual({r['Table']: r['InputState'] for r in tables}, {
            'SigninLogs': 'SuppliedEmpty', 'AADManagedIdentitySignInLogs': 'Unavailable',
            'AADServicePrincipalSignInLogs': 'NotProvided', 'AADNonInteractiveUserSignInLogs': 'NotProvided',
        })
        self.assertEqual(batch['EntraNoFileReceipts'][0]['InputState'], 'Unavailable')

    def test_rejects_entire_batch_on_invalid_schema_counts_or_catalog_pins(self):
        csv = self.entra([(START, APP, RESOURCE)])
        sentinel = self.sentinel()
        valid = json.loads(sentinel.read_text())
        malformed = []
        for pin_source in (csv, sentinel):
            document = json.loads(pin_source.read_text())
            document['CatalogCommit'] = '1' * 40
            malformed.append(document)
        document = json.loads(csv.read_text())
        document['Candidates'][0]['CsvRows'] = 2
        malformed.append(document)
        for candidate in (entra.fixtures.VERIFIED, entra.fixtures.NONVERIFIED, APP.upper()):
            document = copy.deepcopy(valid)
            document['Candidates'][0]['AppId'] = candidate
            malformed.append(document)
        document = copy.deepcopy(valid)
        document['Candidates'][0]['Observations'][0]['Count'] = True
        malformed.append(document)
        document = copy.deepcopy(valid)
        document['Candidates'][0]['Observations'] *= 2
        malformed.append(document)
        document = copy.deepcopy(valid)
        document['Tables'][0].update(AggregateRows=3)
        malformed.append(document)
        document = copy.deepcopy(valid)
        document['ObservedResources'][0]['synthetic-private-field'] = True
        malformed.append(document)
        malformed.append('{"Format": "a", "Format": "b"}')
        for index, bad in enumerate(malformed):
            with self.subTest(index=index):
                result = self.intake(csv, self.write('bad.json', bad))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, '')
                self.assertNotIn('synthetic-private-field', result.stderr)
        self.unchanged()


if __name__ == '__main__':
    unittest.main()
