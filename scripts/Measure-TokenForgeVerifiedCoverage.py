#!/usr/bin/env python3
"""Report verified catalog coverage from explicitly selected, committed public exports."""

import argparse
from datetime import date, datetime
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess

from tokenforge_offline_catalog import OfflineCatalog, app_id_is_canonical, decode


WEEKLY_SCOPE_PATH = re.compile(r'scopes/chunk-[0-9]{4,6}\.json')
SUPPLEMENTAL_SCOPE_PATH = re.compile(r'observations/scopes-[0-9a-f]{12}\.json')
RECEIPT_PATHS = {'coverage-shallow.json': 'Shallow', 'coverage-deep.json': 'Deep'}
CATALOG_PATHS = ('applications.json', 'applications.non-verified.json', 'applications.verified-evidence.json')
DISCLAIMER = 'Observed scopes are session/tenant dependent, not universal consent or guaranteed API access.'
OBSERVATION_FIELDS = {'ClientId', 'ResourceId', 'ObservedAt', 'Scopes', 'Evidence', 'SignatureValidated'}
ASSESSMENT_DATES = {'OldestCompletedAssessmentAt', 'LatestCompletedAssessmentAt'}
RECEIPT_COUNTS = {
    'PublishedApplications', 'AssessedApplications', 'SuccessfulApplications',
    'TotalBatches', 'CompletedBatches', 'PendingBatches', 'ExhaustedBatches',
}
SELECTION_COUNTS = {'SourceCatalogApplications', 'SelectedApplications', 'PublishedCallbackCandidates'}
DEEP_COUNTS = {'DeepSelectionHistoryApplications', 'NeverDeepSelectedCallbackCandidates'}
PAIR_COUNTS = {'SelectedPairs', 'AssessedPairs', 'SuccessfulPairs'}
RECEIPT_TIMINGS = {'MedianBatchSeconds', 'P95BatchSeconds', 'EstimatedRemainingRunnerSeconds'}
UTC_TIMESTAMP = re.compile(
    r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,7}))?(?:Z|\+00:00)'
)


def utc_timestamp(value):
    match = UTC_TIMESTAMP.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError('Invalid UTC timestamp')
    datetime.fromisoformat(match[1])
    return match[1] + '.' + (match[2] or '').ljust(7, '0')


def regular_files(catalog):
    files = set()
    for entry in catalog._read('ls-tree', '-r', '-z', catalog.commit).split(b'\0'):
        if entry:
            metadata, path = entry.split(b'\t', 1)
            if metadata.split()[:2] in ([b'100644', b'blob'], [b'100755', b'blob']):
                files.add(path.decode('utf-8', errors='surrogateescape'))
    return files


def read_blob(catalog, path):
    raw = catalog._read('cat-file', 'blob', f'{catalog.commit}:{path}')
    return raw, {'path': path, 'sha256': hashlib.sha256(raw).hexdigest()}


def read_export(catalog, path, parse):
    raw, source = read_blob(catalog, path)
    try:
        return parse(decode(raw)), source
    except (ValueError, OverflowError):
        raise ValueError(f'Invalid public export: {path}') from None


def scope_rows(document):
    if (not isinstance(document, dict) or document.keys() != {'SchemaVersion', 'Observations', 'Disclaimer'}
            or type(document['SchemaVersion']) is not int or document['SchemaVersion'] != 1
            or document['Disclaimer'] != DISCLAIMER or not isinstance(document['Observations'], list)):
        raise ValueError('Invalid scope export shape')
    for row in document['Observations']:
        if (not isinstance(row, dict) or row.keys() != OBSERVATION_FIELDS
                or not app_id_is_canonical(row['ClientId']) or not app_id_is_canonical(row['ResourceId'])
                or row['Evidence'] != 'AnonymousTenantTokenObservation'
                or type(row['SignatureValidated']) is not bool):
            raise ValueError('Invalid anonymous observation')
        timestamp = utc_timestamp(row['ObservedAt'])
        scopes = row['Scopes']
        if (not isinstance(scopes, list) or not scopes
                or not all(isinstance(scope, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,256}', scope)
                           for scope in scopes)
                or len(set(scopes)) != len(scopes)):
            raise ValueError('Invalid observation scopes')
        yield (row['ClientId'], row['ResourceId'], timestamp, tuple(sorted(scopes))), row


def receipt(document, mode):
    if not isinstance(document, dict):
        raise ValueError('Invalid aggregate receipt')
    version = document.get('SchemaVersion')
    if type(version) is not int or version not in (1, 2, 3):
        raise ValueError('Unsupported aggregate receipt schema')
    counts = RECEIPT_COUNTS.copy()
    nullable_counts = set()
    fields = {'SchemaVersion', 'Week', 'Mode', 'GeneratedAt', 'Complete', 'Evidence',
              'SuccessfulScopeFreshness', 'OldestPendingHours'} | ASSESSMENT_DATES | RECEIPT_TIMINGS
    if version >= 2:
        counts |= SELECTION_COUNTS
        nullable_counts = DEEP_COUNTS
    if version == 3:
        counts |= PAIR_COUNTS
        fields.add('ResourceIds')
    if (document.keys() != fields | counts | nullable_counts or document['Mode'] != mode
            or type(document['Complete']) is not bool
            or document['Evidence'] != 'AssessedForOneAccountNotUniversalSupport'
            or document['SuccessfulScopeFreshness'] != 'InspectAnonymousObservationDates'):
        raise ValueError('Invalid aggregate receipt fields')
    week = document['Week']
    if not isinstance(week, str) or not re.fullmatch(r'[0-9]{4}-W[0-9]{2}', week):
        raise ValueError('Invalid aggregate receipt week')
    date.fromisocalendar(int(week[:4]), int(week[6:]), 1)
    utc_timestamp(document['GeneratedAt'])
    for field in ASSESSMENT_DATES:
        if document[field] is not None:
            utc_timestamp(document[field])
    if version == 3:
        resources = document['ResourceIds']
        if (not isinstance(resources, list) or not resources
                or not all(app_id_is_canonical(value) for value in resources)
                or len(resources) != len(set(resources))):
            raise ValueError('Invalid aggregate receipt resource IDs')
    for field in counts | nullable_counts:
        value = document[field]
        if field in nullable_counts and value is None:
            continue
        if type(value) is not int or value < 0:
            raise ValueError('Invalid aggregate receipt count')
    for field in RECEIPT_TIMINGS | {'OldestPendingHours'}:
        value = document[field]
        if field in RECEIPT_TIMINGS and value is None:
            continue
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise ValueError('Invalid aggregate receipt timing')
    return document


def build_report(catalog, scope_chunks, coverage_receipts):
    files = regular_files(catalog)
    weekly_paths = {path for path in files if WEEKLY_SCOPE_PATH.fullmatch(path)}
    supplemental_paths = {path for path in files if SUPPLEMENTAL_SCOPE_PATH.fullmatch(path)}
    inventory = weekly_paths | supplemental_paths
    if len(scope_chunks) != len(set(scope_chunks)) or set(scope_chunks) - inventory:
        raise ValueError('Select distinct committed weekly (scopes/chunk-NNNN.json) or supplemental '
                         '(observations/scopes-<hash12>.json) scope paths')
    if len(coverage_receipts) != len(set(coverage_receipts)) or set(coverage_receipts) - (RECEIPT_PATHS.keys() & files):
        raise ValueError('Select distinct committed shallow or deep aggregate receipt paths')
    if set(CATALOG_PATHS) - files:
        raise ValueError('Pinned catalog partitions and evidence must be regular files')

    verified = catalog.partition(True)['Applications']
    non_verified = catalog.partition(False)['Applications']
    catalog.app_ids(verified, non_verified)
    evidence = catalog.verified_evidence()
    if not isinstance(evidence, dict) or evidence.keys() != verified.keys():
        raise ValueError('Verified evidence does not match verified partition membership')

    sources = []
    seen = set()
    matched = {}
    excluded = dict(nonVerifiedClient=0, nonVerifiedResource=0, nonVerifiedClientAndResource=0)
    for path in sorted(scope_chunks):
        rows, source = read_export(catalog, path, lambda document: list(scope_rows(document)))
        sources.append(source)
        for key, row in rows:
            if key in seen:
                raise ValueError(f'Duplicate public observation in {path}')
            seen.add(key)
            client_verified = row['ClientId'] in verified
            resource_verified = row['ResourceId'] in verified
            if client_verified and resource_verified:
                matched[key] = {**row, 'SourcePath': path}
            elif client_verified:
                excluded['nonVerifiedResource'] += 1
            elif resource_verified:
                excluded['nonVerifiedClient'] += 1
            else:
                excluded['nonVerifiedClientAndResource'] += 1

    receipts = {}
    for path in sorted(coverage_receipts):
        mode = RECEIPT_PATHS[path]
        aggregate, source = read_export(catalog, path, lambda document: receipt(document, mode))
        receipts[mode.lower()] = {'source': source, 'aggregate': aggregate}

    clients = {key[0] for key in matched}
    resources = {key[1] for key in matched}
    selection = 'none'
    if scope_chunks:
        selection = 'complete' if set(scope_chunks) == inventory else 'partial'
    return {
        'format': 'TokenForgeVerifiedCoverage',
        'schemaVersion': 1,
        'catalog': {
            'commit': catalog.commit,
            'sources': [read_blob(catalog, path)[1] for path in CATALOG_PATHS],
            'verifiedIds': sorted(verified),
            'verifiedIdCount': len(verified),
        },
        'scopeExports': {
            'selection': selection,
            'availablePaths': sorted(inventory),
            'availableWeeklyPaths': sorted(weekly_paths),
            'availableSupplementalPaths': sorted(supplemental_paths),
            'sources': sources,
            'missingRecordStatus': 'absentFromSuppliedPublishedExports' if selection == 'complete' else 'unknown',
            'disclaimer': DISCLAIMER,
            'selectedObservationCount': len(seen),
            'matchedObservationCount': len(matched),
            'excludedObservationCount': sum(excluded.values()),
            'excludedObservationsByEndpoint': excluded,
            'observedVerifiedClientCount': len(clients),
            'observedVerifiedResourceCount': len(resources),
            'observedVerifiedClientResourcePairCount': len({key[:2] for key in matched}),
            'observations': [matched[key] for key in sorted(matched)],
        },
        'aggregateReceipts': receipts,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, default=Path('.'))
    parser.add_argument('--catalog-commit', required=True, help='Full pinned catalog commit SHA')
    parser.add_argument('--scope-chunk', action='append', default=[],
                        help='Committed weekly scope chunk (scopes/chunk-NNNN.json) or supplemental scope export '
                             '(observations/scopes-<hash12>.json), repeatable. Select all pinned scope exports '
                             'for complete coverage.')
    parser.add_argument('--coverage-receipt', action='append', default=[], choices=sorted(RECEIPT_PATHS),
                        help='Committed aggregate receipt path (repeatable)')
    args = parser.parse_args()
    try:
        report = build_report(OfflineCatalog(args.catalog_repo, args.catalog_commit),
                              args.scope_chunk, args.coverage_receipt)
    except (ValueError, KeyError, AttributeError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f'error: {exc}\n')
    print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
