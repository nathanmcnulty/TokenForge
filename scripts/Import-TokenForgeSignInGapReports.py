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
from tokenforge_offline_catalog import OfflineCatalog, app_id_is_canonical


# The existing command modules also expose the offline report and aggregate rules.
entra = import_module('Merge-TokenForgeEntraSignInCsvReports')
sentinel = import_module('Import-TokenForgeSentinelSignInAggregate')

# At 100,000 rows, Entra emits at most one candidate and one resource per
# row. The indented JSON entries cost at most 114 and 170 bytes respectively
# including separators, putting the lists below 29 MB.
# For Sentinel, each aggregate row expands to less than three times its
# compact JSON size, even for a separate candidate with the longest table
# name. The 8 MiB aggregate ceiling thus bounds the lists to 24 MiB.
# 32 MiB covers either producer's lists and fixed report metadata.
MAX_REPORT_BYTES = 32 * 1024 * 1024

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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, required=True)
    parser.add_argument('--catalog-commit', required=True)
    parser.add_argument('--since', required=True)
    parser.add_argument('--until', required=True)
    parser.add_argument('--entra-no-file-receipts', type=Path)
    parser.add_argument('reports', type=Path, nargs='*')
    args = parser.parse_args()
    since, until = [instant(value, require_zone=True) for value in (args.since, args.until)]
    require(since < until and len(args.reports) <= entra.MAX_REPORTS, 'Invalid bounds or too many reports')
    catalog = OfflineCatalog(args.catalog_repo, args.catalog_commit)
    verified, nonverified = [catalog.partition(part)['Applications'] for part in (True, False)]
    catalog.app_ids(verified, nonverified)
    no_file = entra.no_file_receipts(args.entra_no_file_receipts, since, until)
    result = intake(args.reports, args.catalog_commit, verified, nonverified, since, until, no_file)
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        sys.exit('Private intake refused: invalid or unavailable report or pinned catalog.')
