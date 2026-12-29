#!/usr/bin/env python3
"""Reconcile local Entra CSV aggregate receipts without inferring provider coverage."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from tokenforge_entra_csv import EXPORT_KINDS, instant, resource_match
from tokenforge_lib.signin_reports import (
    MAX_BATCH_BYTES, MAX_FILE_BYTES, MAX_REPORTS, no_file_receipts, read_local, require, validate,
)
from tokenforge_offline_catalog import OfflineCatalog


def record_ids(totals, counts, category):
    for identifier, count in counts.items():
        totals[identifier][category] += count


def merge(reports, duplicates, exact_hashes, no_file, catalog_commit, verified, nonverified, since, until):
    by_category = defaultdict(list)
    for key, receipt in reports.items():
        by_category[receipt.category].append((receipt.since, receipt.until, key))

    app_totals, resource_totals = defaultdict(Counter), defaultdict(Counter)
    inputs, ledger = [], []
    for category in EXPORT_KINDS:
        supplied = sorted(by_category[category])
        overlap = set()
        previous = None
        for low, high, key in supplied:
            if previous and low < previous[1]:
                overlap.update((previous[2], key))
            if previous is None or high > previous[1]:
                previous = (low, high, key)
        for low, high, key in supplied:
            receipt = reports[key]
            if key not in overlap:
                record_ids(app_totals, receipt.apps, category)
                record_ids(resource_totals, receipt.resources, category)
            inputs.append({'AggregateSha256': key, 'ExactInputSha256': sorted(exact_hashes[key]),
                           'ExportKind': category, 'Since': low, 'UntilExclusive': high,
                           'OperatorReportedExportStatus': receipt.status, 'Counts': receipt.totals,
                           'IncompleteReasons': receipt.incomplete_reasons, 'Included': key not in overlap,
                           'DuplicateCopiesIgnored': duplicates[key]})
        declared = sorted((low, high, status) for kind, low, high, status in no_file if kind == category)
        bounds = sorted({since, until} | {point for low, high, _ in supplied + declared for point in (low, high)})
        for low, high in zip(bounds, bounds[1:]):
            active = [key for start, end, key in supplied if start <= low < end]
            states = sorted({state for start, end, state in declared if start <= low < end})
            if len(active) > 1:
                status = 'OverlappingAggregates'
            elif active and active[0] in overlap:
                status = 'ExcludedOverlap'
            elif active:
                status = 'ParsedWithIssues' if reports[active[0]].incomplete_reasons else 'ParsedInput'
            else:
                status = 'NoAggregate' if states else 'Missing'
            ledger.append({'ExportKind': category, 'Since': low, 'UntilExclusive': high,
                           'Status': status, 'AggregateSha256': active, 'NoFileStates': states})

    def observations(counts):
        return [{'ExportKind': kind, 'CsvRows': counts[kind]} for kind in EXPORT_KINDS if kind in counts]

    return {
        'Format': 'TokenForgeEntraCsvAssembly', 'SchemaVersion': 1, 'CatalogCommit': catalog_commit,
        'Since': since, 'UntilExclusive': until, 'Source': 'LocalEntraPortalCsvAggregates',
        'SourceWindowCoverage': 'Unknown', 'TenantHistoryComplete': False,
        'ActualAudience': 'UnknownFromEntraSignInExport', 'CountUnit': 'CsvRows',
        'Inputs': inputs, 'Windows': ledger,
        'NoFileReceipts': [{'ExportKind': kind, 'Since': low, 'UntilExclusive': high, 'State': status,
                            'DuplicateCopiesIgnored': n - 1} for (kind, low, high, status), n in sorted(no_file.items())],
        'Candidates': [{'AppId': key, 'Disposition': 'Pending', 'Observations': observations(counts)}
                       for key, counts in sorted(app_totals.items())],
        'ObservedResources': [{'SourceColumn': 'Resource ID', 'Identifier': key,
                               'ExactCatalogAppIdMatch': resource_match(key, verified, nonverified),
                               'Observations': observations(counts)} for key, counts in sorted(resource_totals.items())],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, required=True)
    parser.add_argument('--catalog-commit', required=True)
    parser.add_argument('--since', required=True)
    parser.add_argument('--until', required=True)
    parser.add_argument('--no-file-receipts', type=Path)
    parser.add_argument('reports', type=Path, nargs='*')
    args = parser.parse_args()
    since, until = [instant(value, require_zone=True) for value in (args.since, args.until)]
    require(since < until and len(args.reports) <= MAX_REPORTS, 'Invalid bounds or too many files')
    catalog = OfflineCatalog(args.catalog_repo, args.catalog_commit)
    verified, nonverified = [catalog.partition(part)['Applications'] for part in (True, False)]
    catalog.app_ids(verified, nonverified)

    reports, duplicates, exact_hashes = {}, Counter(), defaultdict(set)
    hashed_bytes = 0
    for path in args.reports:
        raw, report = read_local(path, min(MAX_FILE_BYTES, MAX_BATCH_BYTES - hashed_bytes))
        hashed_bytes += len(raw)
        identity, validated = validate(report, args.catalog_commit, verified, nonverified, since, until)
        exact_hashes[identity].add(hashlib.sha256(raw).hexdigest())
        if identity in reports:
            duplicates[identity] += 1
        else:
            reports[identity] = validated

    failed = no_file_receipts(args.no_file_receipts, since, until)
    result = merge(reports, duplicates, exact_hashes, failed, args.catalog_commit, verified, nonverified, since, until)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 2 if any(row['Status'] != 'ParsedInput' or row['NoFileStates'] for row in result['Windows']) else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        sys.exit('Entra CSV assembly refused: invalid or unavailable aggregate input or pinned catalog.')
