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
    git = entra.EntraCsvTests.git
    unchanged = entra.EntraCsvTests.unchanged
    export = entra.EntraCsvTests.export
    run_adapter = entra.EntraCsvTests.run_adapter

    def setUp(self):
        entra.EntraCsvTests.setUp(self)
        self.pin_claims()

    def pin_claims(self, persistent=False):
        f = entra.fixtures
        owner = 'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee'
        claims = [dict(f.claim('roadtools', 'Old app'), IsResourceCandidate=False, OwnerTenantId=f.VERIFIED)]
        if persistent:
            claims.extend(dict(f.claim(name, 'Persistent resource'), IsResourceCandidate=True, OwnerTenantId=owner)
                          for name in ('resources', 'microsoftApps'))
        self.verified['Applications'][f.VERIFIED] = f.record(claims)
        self.nonverified['Applications'][f.NONVERIFIED]['CatalogRecord'] = f.record([
            f.claim('roadtools', 'Old name')])
        for path, document in zip(self.catalog_files, (self.verified, self.nonverified)):
            path.write_text(json.dumps(document))
        self.before = [path.read_bytes() for path in self.catalog_files]
        self.git('add', '--', *(path.name for path in self.catalog_files))
        self.git('-c', 'user.name=Synthetic', '-c', 'user.email=test@example.invalid',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Pin backlog source claims')
        self.commit = self.git('rev-parse', 'HEAD').stdout.strip()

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

    def public_delta(self, name_only=False, remove_resource=False):
        f = entra.fixtures
        owner = 'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee'
        stamps = {name: {'revision': f.OLD, 'checkedAt': f.TIME} for name in f.NAMES}
        for name in ('roadtools', 'resources'):
            stamps[name].update(revision=f.NEW_REVISION, sha256=f.NEW_HASH)
        ledger = f.delta.claim_ledger(self.verified['Applications'], self.nonverified['Applications'])
        old = ledger[f.VERIFIED][0]
        captures = {
            'roadtools': {f.VERIFIED: [old, f.claim('roadtools', 'Alternate name')],
                          f.NONVERIFIED: [dict(f.claim('roadtools', 'New name'), OwnerTenantId=owner)],
                          APP: [dict(f.claim('roadtools', 'Client hint'), OwnerTenantId=f.VERIFIED)]},
            'resources': {f.VERIFIED: [dict(f.claim('resources', 'Resource hint'),
                                          IsResourceCandidate=True, OwnerTenantId=owner)],
                          APP: [dict(f.claim('resources', 'Alternate owner'), OwnerTenantId=owner)]},
        }
        if name_only:
            captures['resources'][f.VERIFIED] = [ledger[f.VERIFIED][1]]
        if remove_resource:
            del captures['resources'][f.VERIFIED]
        evidence = {}
        conflicts = {}
        receipt = f.delta.compare(self.nonverified, stamps, lambda: ledger,
                                  lambda name, _: f.projection(captures[name]),
                                  evidence, conflicts)
        return {'format': 'TokenForgePublicCatalogDelta', 'schemaVersion': 1, 'baselineCommit': self.commit,
                **receipt, 'claimChanges': f.delta.backlog_claim_changes(receipt, evidence),
                'conflictEvidence': conflicts}

    def test_backlog_uses_legacy_admission_pin_and_refuses_false_shortcuts(self):
        f = entra.fixtures
        url = f.URLS['microsoftApps']
        claim = dict(Location=url, SourceName=url, Evidence='PublishedEntraDocs',
                     Name='Original', IsResourceCandidate=False)
        self.nonverified['Applications'][APP] = {
            'Disposition': 'Pending', 'CatalogRecord': f.record([claim]),
            'Evidence': dict(EvidenceSource='PublishedEntraDocs', PublicSourceRevision=f.NEW_REVISION,
                             PublicCaptureSha256=f.NEW_HASH)}
        self.pin_claims()
        ledger = f.delta.claim_ledger(self.verified['Applications'], self.nonverified['Applications'])
        stamps = {name: dict(revision=f.OLD, checkedAt=f.TIME) for name in f.NAMES}
        stamps['microsoftApps'].update(revision='3' * 40, sha256='c' * 64)
        evidence, conflicts = {}, {}
        delta = f.delta.compare(self.nonverified, stamps, lambda: ledger,
                                lambda *_: f.projection({APP: [dict(claim, Name='Renamed')]}),
                                evidence, conflicts)
        receipt = dict(delta, format='TokenForgePublicCatalogDelta', schemaVersion=1, baselineCommit=self.commit,
                       claimChanges=f.delta.backlog_claim_changes(delta, evidence), conflictEvidence=conflicts)
        result = self.intake('--public-delta', self.write('legacy.json', receipt))
        self.assertEqual(result.returncode, 0, result.stderr)
        transition, = json.loads(result.stdout)['Cases'][0]['PublicClaimChanges']
        self.assertEqual((transition['previousRevision'], transition['previousCaptureSha256']),
                         (f.NEW_REVISION, f.NEW_HASH))
        for field, value in [('previousRevision', f.OLD), ('previousCaptureSha256', f.OLD_HASH)]:
            forged = copy.deepcopy(receipt)
            forged['claimChanges'][0][field] = value
            self.assert_refused(forged)

        for status in ('Unchanged', 'RevisionChangedSameContent'):
            forged = dict(receipt, sources=copy.deepcopy(receipt['sources']), claimChanges=[],
                          conflictEvidence={}, fieldChanges=[])
            stamp = forged['sources']['microsoftApps']
            del stamp['provenanceChanges']
            stamp.update(status=status, verifiedCaptureSha256=f.OLD_HASH)
            if status == 'Unchanged':
                stamp.update(revision=f.OLD)
                del stamp['verifiedCaptureSha256']
            self.assert_refused(forged)

    def test_backlog_ranks_public_evidence_and_joins_matching_observations(self):
        observed = '11111111-1111-1111-1111-111111111111'
        more_observed = '22222222-2222-2222-2222-222222222222'
        csv = self.entra([(START, more_observed, APP)] * 100 + [(START, observed, APP), (START, APP, APP)])
        aggregate = {'Tables': [{'Table': 'SigninLogs', 'State': 'Supplied', 'Rows': [
            {'Field': 'ResourceServicePrincipalId', 'Identifier': APP, 'Count': 10},
        ]}]}
        aggregate = {**json.loads(SAMPLE.read_bytes()), **aggregate}
        sentinel = self.sentinel(self.write('object-id.json', aggregate))
        receipt = self.public_delta()
        delta = self.write('public-delta.json', receipt)
        result = self.intake(csv, sentinel, '--public-delta', delta)
        self.assertEqual(result.returncode, 0, result.stderr)
        backlog = json.loads(result.stdout)
        self.assertEqual(backlog['Format'], 'TokenForgePrivateAnalystBacklog')
        entity, ownership, other, observation, larger_observation = backlog['Cases']
        self.assertEqual([(row['AppId'], row['Priority']) for row in backlog['Cases']],
                         [(entra.fixtures.VERIFIED, 1), (APP, 2), (entra.fixtures.NONVERIFIED, 3),
                          (observed, 4), (more_observed, 4)])
        self.assertEqual(entity['Reasons'], ['EntityTypeConflict', 'ContradictoryOwnershipHints', 'PublicClaimChange'])
        self.assertEqual(ownership['Reasons'], ['ContradictoryOwnershipHints', 'PublicClaimChange', 'SignInObservation'])
        self.assertEqual(other['Reasons'], ['PublicClaimChange'])
        self.assertEqual(observation['Reasons'], ['SignInObservation'])
        self.assertEqual(observation['Observations'][0]['Count'], 1)
        self.assertEqual(larger_observation['Observations'][0]['Count'], 100)
        self.assertEqual(len(ownership['PublicClaimChanges']), 2)
        conflict = next(row for row in entity['PublicFieldChanges'] if row['field'] == 'IsResourceCandidate')
        self.assertEqual(conflict['competingClaims']['current'][0]['values'], [False])
        self.assertEqual([row['SourceField'] for row in ownership['ComparableResourceObservations']], ['Resource ID'])
        self.assertIn('ResourceServicePrincipalId', [row['SourceField']
                      for resource in backlog['ObservedResources'] for row in resource['Observations']])

        for row in receipt['claimChanges']:
            row['previousClaims'].reverse()
            row['currentClaims'].reverse()
        receipt['claimChanges'].reverse()
        receipt['fieldChanges'].reverse()
        self.write(delta.name, receipt)
        self.assertEqual(result.stdout, self.intake(sentinel, csv, '--public-delta', delta).stdout)
        self.unchanged()

    def test_backlog_refuses_wrong_pin_incomplete_delta_and_missing_claim_evidence(self):
        for overrides in ({'baselineCommit': '1' * 40}, {'complete': False}, {'claimChanges': None}):
            with self.subTest(overrides=overrides):
                delta = self.write('invalid-delta.json', {**self.public_delta(), **overrides})
                result = self.intake('--public-delta', delta)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, '')

    def test_backlog_ranks_persistent_conflicts_when_only_the_name_changes(self):
        f = entra.fixtures
        self.pin_claims(persistent=True)
        receipt = self.public_delta(name_only=True)
        result = self.intake('--public-delta', self.write('names.json', receipt))
        self.assertEqual(result.returncode, 0, result.stderr)
        entity = json.loads(result.stdout)['Cases'][0]
        self.assertEqual((entity['AppId'], entity['Priority']), (f.VERIFIED, 1))
        self.assertEqual(entity['Reasons'], ['EntityTypeConflict', 'ContradictoryOwnershipHints', 'PublicClaimChange'])
        self.assertEqual([row['field'] for row in entity['PublicFieldChanges']], ['Name'])
        self.assertEqual([row['source'] for row in entity['PublicClaimChanges']], ['roadtools'])
        for field, sides in entity['PublicConflictEvidence'].items():
            with self.subTest(field=field):
                for side, claims in sides.items():
                    self.assertEqual({row['source'] for row in claims}, set(f.NAMES))
                    by_source = {row['source']: row for row in claims}
                    self.assertEqual(by_source['microsoftApps']['captureSha256'], f.OLD_HASH)
                    self.assertEqual(by_source['resources']['captureSha256'],
                                     f.OLD_HASH if side == 'previous' else f.NEW_HASH)

    def test_backlog_refuses_partial_and_mismatched_field_transitions(self):
        f = entra.fixtures
        for defect in ('missingSource', 'wrongCapture', 'wrongPreviousCapture', 'wrongRevision',
                       'wrongPreviousRevision', 'wrongUrl', 'wrongValues', 'missingField', 'missingConflict'):
            with self.subTest(defect=defect):
                receipt = self.public_delta()
                row = next(row for row in receipt['fieldChanges']
                           if row['appId'] == f.VERIFIED and row['source'] == 'resources')
                if defect == 'missingSource':
                    receipt['claimChanges'] = [change for change in receipt['claimChanges']
                                               if (change['appId'], change['source']) != (f.VERIFIED, 'resources')]
                elif defect == 'missingField':
                    receipt['fieldChanges'].remove(row)
                elif defect == 'missingConflict':
                    del receipt['conflictEvidence'][f.VERIFIED]['OwnerTenantId']
                else:
                    key, value = {
                        'wrongCapture': ('captureSha256', 'a' * 64),
                        'wrongPreviousCapture': ('previousCaptureSha256', '9' * 64),
                        'wrongRevision': ('revision', 'a' * 40),
                        'wrongPreviousRevision': ('previousRevision', 'a' * 40),
                        'wrongUrl': ('url', f.URLS['roadtools']),
                        'wrongValues': ('addedValues', ['unrelated']),
                    }[defect]
                    row[key] = value
                result = self.intake('--public-delta', self.write('mismatched.json', receipt))
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, '')

    def test_backlog_reconstructs_removed_source_claims(self):
        f = entra.fixtures
        self.pin_claims(persistent=True)
        receipt = self.public_delta(name_only=True, remove_resource=True)
        result = self.intake('--public-delta', self.write('removed.json', receipt))
        self.assertEqual(result.returncode, 0, result.stderr)
        case = json.loads(result.stdout)['Cases'][0]
        self.assertEqual((case['AppId'], case['Priority']), (f.VERIFIED, 1))
        sides = case['PublicConflictEvidence']['IsResourceCandidate']
        self.assertEqual({claim['source'] for claim in sides['previous']}, set(f.NAMES))
        self.assertEqual({claim['source'] for claim in sides['current']}, {'microsoftApps', 'roadtools'})
        self.assertIn('SourceClaimRemoved', {row['reason'] for row in case['PublicClaimChanges']})

    def test_backlog_refuses_conflict_contributors_removed_from_both_views(self):
        f = entra.fixtures
        self.pin_claims(persistent=True)
        receipt = self.public_delta(name_only=True)
        sides = receipt['conflictEvidence'][f.VERIFIED]['IsResourceCandidate']
        for claims in sides.values():
            claims[:] = [claim for claim in claims if claim['source'] == 'roadtools']
        self.assert_refused(receipt)

    def test_backlog_refuses_forged_transition_inventory_and_provenance(self):
        f = entra.fixtures
        for defect in ('coordinated-stamps', 'prior-digest', 'current-digest', 'new-app-digest',
                       'prior-claims-and-digest', 'missing-inventory-pair', 'duplicate-inventory-pair',
                       'duplicate-transition', 'duplicate-new-source', 'duplicate-field-value',
                       'missing-source', 'wrong-status', 'wrong-time'):
            with self.subTest(defect=defect):
                receipt = self.public_delta()
                source = receipt['sources']['roadtools']
                inventory = source['provenanceChanges']
                row = next(row for row in receipt['claimChanges']
                           if (row['appId'], row['source']) == (f.VERIFIED, 'roadtools'))
                if defect == 'coordinated-stamps':
                    for change in [row, *receipt['fieldChanges']]:
                        if (change['appId'], change['source']) == (f.VERIFIED, 'roadtools'):
                            change['captureSha256'] = 'f' * 64
                elif defect in ('prior-digest', 'current-digest'):
                    key = 'previousClaimsSha256' if defect == 'prior-digest' else 'currentClaimsSha256'
                    inventory[0][key] = 'f' * 64
                elif defect == 'new-app-digest':
                    receipt['newApplications'][0]['currentClaimsSha256']['roadtools'] = 'f' * 64
                elif defect == 'prior-claims-and-digest':
                    row['previousClaims'][0]['Evidence'] = 'Different evidence'
                    inventory[0]['previousClaimsSha256'] = f.delta.claims_digest(
                        f.delta.claims_for(row['previousClaims'], f.URLS['roadtools']))
                elif defect == 'missing-inventory-pair':
                    del inventory[0]
                elif defect == 'duplicate-inventory-pair':
                    inventory.append(inventory[0])
                elif defect == 'duplicate-transition':
                    receipt['claimChanges'].append(row)
                elif defect == 'duplicate-new-source':
                    receipt['newApplications'][0]['sources'].append('roadtools')
                elif defect == 'duplicate-field-value':
                    change = next(row for row in receipt['fieldChanges'] if row['addedValues'])
                    change['addedValues'].append(change['addedValues'][0])
                elif defect == 'missing-source':
                    del receipt['sources']['microsoftApps']
                elif defect == 'wrong-status':
                    source['status'] = 'RevisionChangedSameContent'
                else:
                    source['committedAt'] = '2026-01-06'
                self.assert_refused(receipt)

    def assert_refused(self, receipt):
        result = self.intake('--public-delta', self.write('invalid-evidence.json', receipt))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, '')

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

    def test_accepts_high_cardinality_entra_producer_output(self):
        count = 35_000
        report = self.entra(
            (START, f'90000000-0000-0000-0000-{index:012x}', f'91000000-0000-0000-0000-{index:012x}')
            for index in range(count)
        )
        self.assertGreater(report.stat().st_size, 8 * 1024 * 1024)
        result = self.intake(report)
        self.assertEqual(result.returncode, 0, result.stderr)
        batch = json.loads(result.stdout)
        self.assertFalse(batch['Inputs'][0]['RowCapReached'])
        self.assertEqual(batch['Inputs'][0]['Counts']['CsvRows'], count)
        self.assertEqual(len(batch['Cases']), count)
        self.assertEqual(len(batch['ObservedResources']), count)
        self.unchanged()

    def test_accepts_high_cardinality_sentinel_producer_output(self):
        count = 50_000
        aggregate = json.loads(SAMPLE.read_bytes())
        aggregate['Tables'] = [{
            'Table': 'AADNonInteractiveUserSignInLogs', 'State': 'Supplied',
            'Rows': [{'Field': 'ResourceIdentity', 'Identifier': f'91000000-0000-0000-0000-{index:012x}', 'Count': 1}
                     for index in range(count)],
        }]
        report = self.sentinel(self.write('large-aggregate.json', aggregate))
        self.assertGreater(report.stat().st_size, 8 * 1024 * 1024)
        result = self.intake(report)
        self.assertEqual(result.returncode, 0, result.stderr)
        batch = json.loads(result.stdout)
        self.assertEqual(len(batch['ObservedResources']), count)
        self.assertEqual(batch['Cases'], [])
        self.unchanged()

    def test_enforces_report_and_batch_byte_limits_without_partial_output(self):
        report = self.entra([(START, APP, RESOURCE)])
        oversized = self.repo / 'oversized.json'
        # Trailing JSON whitespace keeps the document valid at either size.
        raw = report.read_bytes()
        limit = 32 * 1024 * 1024
        oversized.write_bytes(raw.ljust(limit, b' '))
        result = self.intake(oversized, oversized)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['Inputs'][0]['DuplicateCopiesIgnored'], 1)
        result = self.intake(oversized, oversized, report)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        with oversized.open('ab') as output:
            output.write(b' ')
        result = self.intake(report, oversized)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        self.unchanged()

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
