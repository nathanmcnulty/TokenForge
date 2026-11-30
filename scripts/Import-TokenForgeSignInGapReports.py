#!/usr/bin/env python3
"""Prepare a private pending-case batch from retained Entra and Sentinel gap reports."""

import argparse
from collections import Counter, defaultdict
import hashlib
from importlib import import_module
import json
from pathlib import Path
import subprocess
import sys

from tokenforge_entra_csv import PORTAL_ROW_CAP, instant, resource_match
from tokenforge_offline_catalog import OfflineCatalog, app_id_is_canonical, claim_ledger


# The existing command modules also expose the offline report and aggregate rules.
entra = import_module('Merge-TokenForgeEntraSignInCsvReports')
sentinel = import_module('Import-TokenForgeSentinelSignInAggregate')
public_delta = import_module('Diff-TokenForgePublicCatalog')

# At 100,000 rows, Entra emits at most one candidate and one resource per
# row. The indented JSON entries cost at most 114 and 170 bytes respectively
# including separators, putting the lists below 29 MB.
# For Sentinel, each aggregate row expands to less than three times its
# compact JSON size, even for a separate candidate with the longest table
# name. The 8 MiB aggregate ceiling thus bounds the lists to 24 MiB.
# 32 MiB covers either producer's lists and fixed report metadata.
MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_DELTA_BYTES = 256 * 1024 * 1024

SENTINEL_FORMAT = 'TokenForgeSentinelSignInGapReport'
SENTINEL_PROVENANCE = {
    'Format': SENTINEL_FORMAT, 'SchemaVersion': 1, 'TimeColumn': 'TimeGenerated',
    'WorkspaceAvailability': 'Unknown', 'RetentionCoverage': 'Unknown',
    'TenantHistoryComplete': False, 'ActualAudience': 'UnknownFromSentinelSignInLogs',
}
fields = entra.fields
require = entra.require


def entra_observations(report, receipt):
    for identifier, count in receipt.apps.items():
        yield identifier, {'SourceField': 'Application ID', 'Count': count}, True
    for row in report['ObservedResources']:
        yield row['Identifier'], {
            'SourceField': row['SourceColumn'], 'Count': row['CsvRows'],
            'ExactCatalogAppIdMatch': row['ExactCatalogAppIdMatch'],
        }, False


def validate_entra(report, commit, verified, nonverified, since, until):
    _, receipt = entra.validate(report, commit, verified, nonverified, since, until)
    rows = receipt.totals['CsvRows']
    return {
        'Since': receipt.since, 'UntilExclusive': receipt.until, 'ExportKind': receipt.category,
        'InputState': 'Supplied' if rows else 'SuppliedEmpty', 'CountUnit': 'CsvRows',
        'RowCapReached': rows == PORTAL_ROW_CAP, 'Counts': receipt.totals,
        'OperatorReportedExportStatus': receipt.status, 'IncompleteReasons': receipt.incomplete_reasons,
    }, entra_observations(report, receipt)


def validate_sentinel(report, commit, verified, nonverified, since, until):
    fields(report, SENTINEL_PROVENANCE.keys() |
           {'CatalogCommit', 'Since', 'UntilExclusive', 'Tables', 'Candidates', 'ObservedResources'})
    require(all(type(report[key]) is type(value) and report[key] == value
                for key, value in SENTINEL_PROVENANCE.items()) and report['CatalogCommit'] == commit,
            'Invalid Sentinel provenance or pin')
    low, high = (instant(sentinel.utc_instant(report[key]), require_zone=True)
                 for key in ('Since', 'UntilExclusive'))
    require(since <= low < high <= until, 'Sentinel report is outside the validation envelope')
    require(all(isinstance(report[key], list) for key in ('Tables', 'Candidates', 'ObservedResources')),
            'Invalid Sentinel report lists')
    tables = {}
    for row in report['Tables']:
        fields(row, {'Table', 'Availability', 'InputState', 'AggregateRows'})
        table, state, rows = row['Table'], row['InputState'], row['AggregateRows']
        require(table in sentinel.TABLE_FIELDS and table not in tables and row['Availability'] == 'Unknown'
                and state in ('Supplied', 'Unavailable', 'NotProvided') and type(rows) is int and rows >= 0
                and (state == 'Supplied' or rows == 0), 'Invalid Sentinel table receipt')
        tables[table] = {**row, 'InputState': 'SuppliedEmpty' if state == 'Supplied' and rows == 0 else state}
    require(tables.keys() == sentinel.TABLE_FIELDS.keys(), 'Missing Sentinel table receipt')

    seen = set()
    visible = Counter()
    observations = []

    def add(table, field, identifier, count, client, match=None):
        require(tables[table]['InputState'] == 'Supplied' and field in sentinel.TABLE_FIELDS[table] and
                app_id_is_canonical(identifier) and type(count) is int and 0 < count < 2**63 and
                (table, field, identifier) not in seen, 'Invalid or duplicate Sentinel observation')
        seen.add((table, field, identifier))
        visible[table] += 1
        entry = {'Table': table, 'SourceField': field, 'Count': count}
        if not client:
            entry['ExactCatalogAppIdMatch'] = match
        observations.append((identifier, entry, client))

    apps = set()
    for row in report['Candidates']:
        fields(row, {'AppId', 'Disposition', 'Observations'})
        identifier = row['AppId']
        require(app_id_is_canonical(identifier) and identifier not in apps and
                identifier not in verified and identifier not in nonverified and row['Disposition'] == 'Pending'
                and isinstance(row['Observations'], list) and row['Observations'], 'Invalid Sentinel candidate')
        apps.add(identifier)
        for observation in row['Observations']:
            fields(observation, {'Table', 'Count'})
            add(observation['Table'], 'AppId', identifier, observation['Count'], True)
    for row in report['ObservedResources']:
        fields(row, {'Table', 'SourceField', 'Identifier', 'Count', 'ExactCatalogAppIdMatch'})
        field, identifier = row['SourceField'], row['Identifier']
        require(field != 'AppId' and app_id_is_canonical(identifier), 'Invalid Sentinel resource')
        match = 'NotComparable' if field == 'ResourceServicePrincipalId' else resource_match(identifier, verified, nonverified)
        require(row['ExactCatalogAppIdMatch'] == match, 'Incorrect Sentinel resource catalog comparison')
        add(row['Table'], field, identifier, row['Count'], False, match)
    # Only AppId rows already in the pinned catalog are omitted by the importer.
    require(all(0 <= row['AggregateRows'] - visible[table] <= len(verified) + len(nonverified)
                for table, row in tables.items()), 'Inconsistent Sentinel table totals')
    return {
        'Since': low, 'UntilExclusive': high, 'CountUnit': 'ReportedSignIns',
        'Tables': [tables[key] for key in sorted(tables)],
    }, observations


def intake(paths, commit, verified, nonverified, since, until, no_file):
    inputs, cases, resources = {}, defaultdict(list), defaultdict(list)
    remaining = entra.MAX_BATCH_BYTES
    for path in paths:
        raw, report = entra.read_local(path, min(MAX_REPORT_BYTES, remaining))
        remaining -= len(raw)
        digest = hashlib.sha256(raw).hexdigest()
        if digest in inputs:
            inputs[digest]['DuplicateCopiesIgnored'] += 1
            continue
        source = report['Format']
        if source == entra.REPORT_FORMAT:
            receipt, observations = validate_entra(report, commit, verified, nonverified, since, until)
        elif source == SENTINEL_FORMAT:
            receipt, observations = validate_sentinel(report, commit, verified, nonverified, since, until)
        else:
            raise ValueError('Unsupported report format')
        inputs[digest] = {'ReportSha256': digest, 'Format': source, 'DuplicateCopiesIgnored': 0, **receipt}
        for identifier, observation, client in observations:
            destination = cases if client else resources
            destination[identifier].append({'ReportSha256': digest, **observation})

    def ordered(observations):
        return sorted(observations, key=lambda row: (row['ReportSha256'], row.get('Table', ''), row['SourceField']))

    return {
        'Format': 'TokenForgePrivateSignInGapIntake', 'SchemaVersion': 1, 'CatalogCommit': commit,
        'Since': since, 'UntilExclusive': until, 'TenantHistoryComplete': False,
        'Inputs': [inputs[digest] for digest in sorted(inputs)],
        'EntraNoFileReceipts': [
            {'ExportKind': kind, 'Since': low, 'UntilExclusive': high, 'InputState': state,
             'DuplicateCopiesIgnored': copies - 1}
            for (kind, low, high, state), copies in sorted(no_file.items())
        ],
        'Cases': [{'AppId': identifier, 'Disposition': 'Pending', 'Observations': ordered(observations)}
                  for identifier, observations in sorted(cases.items())],
        'ObservedResources': [{'Identifier': identifier, 'Observations': ordered(observations)}
                              for identifier, observations in sorted(resources.items())],
    }


PRIORITY_REASONS = ('EntityTypeConflict', 'ContradictoryOwnershipHints',
                    'PublicClaimChange', 'SignInObservation')


def ordered_json(rows):
    require(isinstance(rows, list), 'Expected evidence list')
    return sorted(rows, key=lambda row: json.dumps(row, sort_keys=True))


def claim_sides(row):
    fields(row, {'previous', 'current'})
    sides = {}
    for side in ('previous', 'current'):
        require(isinstance(row[side], list), 'Expected source claims')
        claims = []
        for claim in row[side]:
            fields(claim, {'source', 'url', 'revision', 'captureSha256', 'values'})
            claims.append({**claim, 'values': ordered_json(claim['values'])})
        sides[side] = ordered_json(claims)
    return sides


def conflict_reason(field, evidence):
    values = [value for claims in evidence.values() for claim in claims for value in claim['values']]
    if field == 'IsResourceCandidate' and {value for value in values if type(value) is bool} == {True, False}:
        return 'EntityTypeConflict'
    if field == 'OwnerTenantId' and len({value for value in values if app_id_is_canonical(value)}) > 1:
        return 'ContradictoryOwnershipHints'
    return None


def transition_inventory(delta, prior, ledger):
    sources = delta['sources']
    fields(sources, set(prior))
    inventory = {}
    for name, old in prior.items():
        stamp = sources[name]
        status = stamp['status']
        require(status in public_delta.COMPLETE_STATUSES, 'Incomplete source replay')
        keys = {'status', 'url', 'previousRevision', 'revision', 'checkedAt', 'committedAt'}
        if status != 'Unchanged':
            keys.add('verifiedCaptureSha256')
        if status == 'Compared':
            keys.add('provenanceChanges')
        fields(stamp, keys)
        capture = stamp.get('verifiedCaptureSha256', old['sha256'])
        require(stamp['url'] == old['url'] and stamp['previousRevision'] == old['revision']
                and public_delta.hex_id(stamp['revision'], 40) and public_delta.hex_id(capture, 64)
                and (stamp['revision'] == old['revision']) == (status == 'Unchanged')
                and (capture == old['sha256']) == (status != 'Compared')
                and public_delta.utc(stamp['checkedAt'])
                and (stamp['committedAt'] is None or public_delta.utc(stamp['committedAt'])),
                'Source replay does not match pinned provenance')
        changes = stamp.get('provenanceChanges', [])
        require(isinstance(changes, list), 'Invalid existing-app inventory')
        for row in changes:
            fields(row, {'appId', 'previousClaimsSha256', 'currentClaimsSha256'})
            app_id = row['appId']
            pair = (app_id, name)
            require(app_id in ledger and pair not in inventory, 'Invalid existing-app inventory pair')
            inventory[pair] = (row['previousClaimsSha256'], row['currentClaimsSha256'])

    new_apps = set()
    require(isinstance(delta['newApplications'], list), 'Invalid new-app inventory')
    for row in delta['newApplications']:
        fields(row, {'appId', 'sources', 'disposition', 'currentClaimsSha256'})
        app_id = row['appId']
        require(app_id_is_canonical(app_id) and app_id not in ledger and app_id not in new_apps
                and row['disposition'] == 'Pending', 'Invalid new-app inventory entry')
        new_apps.add(app_id)
        names = row['sources']
        require(isinstance(names, list) and names and len(set(names)) == len(names)
                and all(name in sources and sources[name]['status'] == 'Compared' for name in names),
                'Invalid new-app inventory sources')
        fields(row['currentClaimsSha256'], set(names))
        for name in names:
            sha256 = row['currentClaimsSha256'][name]
            require(public_delta.hex_id(sha256, 64), 'Invalid projected new-app digest')
            inventory[app_id, name] = (None, sha256)
    return inventory


def transition_claims(claims, url):
    require(isinstance(claims, list), 'Expected transition claims')
    canonical = public_delta.claims_for(claims, url)
    require(len(canonical) == len(claims), 'Duplicate or foreign-source transition claim')
    return canonical


def field_row(row):
    return {**row, 'addedValues': ordered_json(row['addedValues']),
            'removedValues': ordered_json(row['removedValues']),
            'competingClaims': claim_sides(row['competingClaims'])}


def reconstruct(delta, prior, ledger):
    inventory = transition_inventory(delta, prior, ledger)
    sources = delta['sources']
    changed_apps = {app_id for app_id, _ in inventory}
    # Start from pinned claims, including apps with no transition for a compared source.
    projected = {name: {} for _, name in inventory}
    transitions = []
    for row in delta['claimChanges']:
        fields(row, {'appId', 'source', 'url', 'previousRevision', 'previousCaptureSha256',
                     'revision', 'captureSha256', 'checkedAt', 'reason', 'previousClaims', 'currentClaims'})
        app_id, name = row['appId'], row['source']
        pair = (app_id, name)
        require(pair in inventory, 'Unexpected or duplicate public claim transition')
        old, stamp = prior[name], sources[name]
        before = public_delta.claims_for(ledger.get(app_id, ()), old['url'])
        after = transition_claims(row['currentClaims'], old['url'])
        require(before == transition_claims(row['previousClaims'], old['url']) and before != after
                and inventory.pop(pair) == (public_delta.claims_digest(before), public_delta.claims_digest(after)),
                'Public transition claims disagree with pinned claims or receipt inventory')
        reason = ('NewAppId' if app_id not in ledger else 'SourceClaimAdded' if not before else
                  'SourceClaimRemoved' if not after else 'SourceClaimChanged')
        header = {'url': old['url'], 'previousRevision': old['revision'], 'previousCaptureSha256': old['sha256'],
                  'revision': stamp['revision'], 'captureSha256': stamp['verifiedCaptureSha256'],
                  'checkedAt': stamp['checkedAt'], 'reason': reason}
        require(all(row[key] == value for key, value in header.items()),
                'Public transition disagrees with source provenance')
        projected[name][app_id] = after
        transitions.append({**row, 'previousClaims': ordered_json(row['previousClaims']),
                            'currentClaims': ordered_json(row['currentClaims'])})
    require(not inventory, 'Missing public claim transitions')

    for name, apps in projected.items():
        for app_id in changed_apps - apps.keys():
            apps[app_id] = public_delta.claims_for(ledger.get(app_id, ()), prior[name]['url'])

    conflicts = {}
    changes = public_delta.field_changes(prior, sources, ledger, projected, changed_apps, conflicts)
    changes = [field_row(row) for row in changes]
    require(sorted(map(public_delta.canonical, changes)) ==
            sorted(public_delta.canonical(field_row(row)) for row in delta['fieldChanges']),
            'Public field changes disagree with reconstructed claims')
    fields(delta['conflictEvidence'], changed_apps)
    for app_id, expected in conflicts.items():
        observed = delta['conflictEvidence'][app_id]
        fields(observed, set(expected))
        for field, sides in expected.items():
            require(public_delta.canonical(claim_sides(observed[field])) ==
                    public_delta.canonical(claim_sides(sides)),
                    'Public conflict evidence disagrees with reconstructed claims')
    return transitions, changes, conflicts


def backlog(batch, delta, baseline, ledger):
    require(delta['format'] == 'TokenForgePublicCatalogDelta' and type(delta['schemaVersion']) is int
            and delta['schemaVersion'] == 1 and delta['baselineCommit'] == batch['CatalogCommit']
            and delta['complete'] is True and delta['coverageGaps'] == {}
            and all(isinstance(delta[key], list) for key in ('claimChanges', 'fieldChanges')),
            'Public replay must include complete backlog evidence at the private intake catalog pin')
    cases = {}

    def case(app_id):
        require(app_id_is_canonical(app_id), 'Invalid public AppId')
        return cases.setdefault(app_id, {
            'AppId': app_id, 'Disposition': 'Pending', 'Reasons': [], 'PublicClaimChanges': [],
            'PublicFieldChanges': [], 'Observations': [], 'ComparableResourceObservations': [],
        })

    for row in batch['Cases']:
        item = case(row['AppId'])
        item['Observations'] = row['Observations']
        item['Reasons'].append('SignInObservation')

    transitions, changes, conflicts = reconstruct(delta, public_delta.pinned_sources(baseline), ledger)
    for row in transitions:
        item = case(row['appId'])
        item['PublicClaimChanges'].append(row)
        item['Reasons'].append('PublicClaimChange')
    for row in changes:
        cases[row['appId']]['PublicFieldChanges'].append(row)
    for app_id, evidence in conflicts.items():
        item = cases[app_id]
        item['PublicConflictEvidence'] = {}
        for field, row in evidence.items():
            sides = claim_sides(row)
            reason = conflict_reason(field, sides)
            if reason:
                item['Reasons'].append(reason)
                item['PublicConflictEvidence'][field] = sides

    for row in batch['ObservedResources']:
        item = cases.get(row['Identifier'])
        if item is not None:
            item['ComparableResourceObservations'] = [
                observation for observation in row['Observations']
                if observation['ExactCatalogAppIdMatch'] != 'NotComparable'
            ]

    for item in cases.values():
        item['PublicClaimChanges'] = ordered_json(item['PublicClaimChanges'])
        item['PublicFieldChanges'] = ordered_json(item['PublicFieldChanges'])
        item['Reasons'] = [reason for reason in PRIORITY_REASONS if reason in item['Reasons']]
        item['Priority'] = PRIORITY_REASONS.index(item['Reasons'][0]) + 1
    return {**batch, 'Format': 'TokenForgePrivateAnalystBacklog',
            'Cases': sorted(cases.values(), key=lambda item: (item['Priority'], item['AppId']))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, required=True)
    parser.add_argument('--catalog-commit', required=True)
    parser.add_argument('--since', required=True)
    parser.add_argument('--until', required=True)
    parser.add_argument('--entra-no-file-receipts', type=Path)
    parser.add_argument('--public-delta', type=Path, help='Complete offline replay with --backlog-evidence')
    parser.add_argument('reports', type=Path, nargs='*')
    args = parser.parse_args()
    since, until = [instant(value, require_zone=True) for value in (args.since, args.until)]
    require(since < until and len(args.reports) <= entra.MAX_REPORTS, 'Invalid bounds or too many reports')
    catalog = OfflineCatalog(args.catalog_repo, args.catalog_commit)
    baseline = catalog.partition(False)
    verified, nonverified = catalog.partition(True)['Applications'], baseline['Applications']
    catalog.app_ids(verified, nonverified)
    no_file = entra.no_file_receipts(args.entra_no_file_receipts, since, until)
    result = intake(args.reports, args.catalog_commit, verified, nonverified, since, until, no_file)
    if args.public_delta is not None:
        _, delta = entra.read_local(args.public_delta, MAX_DELTA_BYTES)
        result = backlog(result, delta, baseline, claim_ledger(verified, nonverified))
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        sys.exit('Private intake refused: invalid or unavailable report, replay, or pinned catalog.')
