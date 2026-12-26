#!/usr/bin/env python3
"""Report verified catalog coverage from explicitly selected, committed public exports."""

import argparse
from datetime import date
import json
import math
from pathlib import Path
import re
import subprocess

from tokenforge_offline_catalog import (
    CATALOG_PATHS, DISCLAIMER, SUPPLEMENTAL_SCOPE_PATH, WEEKLY_SCOPE_PATH, OfflineCatalog,
    read_export, regular_files, scope_rows, utc_timestamp,
)


RECEIPT_PATHS = {'coverage-shallow.json': 'Shallow', 'coverage-deep.json': 'Deep'}
ASSESSMENT_DATES = {'OldestCompletedAssessmentAt', 'LatestCompletedAssessmentAt'}
RECEIPT_COUNTS = {
    'PublishedApplications', 'AssessedApplications', 'SuccessfulApplications',
    'TotalBatches', 'CompletedBatches', 'PendingBatches', 'ExhaustedBatches',
}
SELECTION_COUNTS = {'SourceCatalogApplications', 'SelectedApplications', 'PublishedCallbackCandidates'}
DEEP_COUNTS = {'DeepSelectionHistoryApplications', 'NeverDeepSelectedCallbackCandidates'}
GRAPH_RESOURCE = '00000003-0000-0000-c000-000000000000'
ARM_RESOURCE = '797f4846-ba00-4fd7-ba43-dac1f8f63013'
PAIR_COUNTS = {'SelectedPairs', 'AssessedPairs', 'SuccessfulPairs'}
RECEIPT_TIMINGS = {'MedianBatchSeconds', 'P95BatchSeconds', 'EstimatedRemainingRunnerSeconds'}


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
    # Keep archived versions compatible with Assert-TfCiReport in TokenForgeCiState.ps1.
    if not document['SuccessfulApplications'] <= document['AssessedApplications'] <= document['PublishedApplications']:
        raise ValueError('Invalid application coverage')
    if version >= 2:
        validate_selection(document)
    if version == 3:
        validate_pairs(document)
    return document


def validate_selection(document):
    pending = document['PendingBatches']
    if (document['CompletedBatches'] + pending != document['TotalBatches']
            or document['ExhaustedBatches'] > pending or document['Complete'] != (pending == 0)):
        raise ValueError('Invalid batch coverage')

    source = document['SourceCatalogApplications']
    selected = document['SelectedApplications']
    callbacks = document['PublishedCallbackCandidates']
    shallow = document['Mode'] == 'Shallow'
    if (source > 100_000 or selected != document['PublishedApplications'] or selected > source
            or callbacks > source or (shallow and selected != source)):
        raise ValueError('Invalid selection coverage')

    history = document['DeepSelectionHistoryApplications']
    never = document['NeverDeepSelectedCallbackCandidates']
    if (history is None) != (never is None) or (shallow and history is not None):
        raise ValueError('Invalid selection history')
    if history is not None and (not selected <= history <= source
                                or not max(0, callbacks - history) <= never <= min(callbacks, source - history)):
        raise ValueError('Invalid deep selection coverage')


def validate_pairs(document):
    resources = document['ResourceIds']
    if (resources not in ([GRAPH_RESOURCE], [ARM_RESOURCE], [GRAPH_RESOURCE, ARM_RESOURCE])
            or (document['Mode'] == 'Shallow' and resources != [GRAPH_RESOURCE])):
        raise ValueError('Invalid aggregate receipt resource IDs')
    count = len(resources)
    successful = document['SuccessfulApplications']
    if (document['SelectedPairs'] != document['SelectedApplications'] * count
            or document['AssessedPairs'] != document['AssessedApplications'] * count
            or not successful <= document['SuccessfulPairs'] <= successful * count
            or document['SuccessfulPairs'] > document['AssessedPairs']):
        raise ValueError('Invalid pair coverage')


def build_report(catalog, scope_chunks, coverage_receipts):
    report, _, _ = build_report_with_catalog(catalog, scope_chunks, coverage_receipts)
    return report


def build_report_with_catalog(catalog, scope_chunks, coverage_receipts):
    """Build the ledger and return the validated verified records and evidence used in it."""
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

    verified_partition, verified_source = catalog.partition(True, with_source=True)
    verified = verified_partition['Applications']
    non_verified_partition, non_verified_source = catalog.partition(False, with_source=True)
    catalog.app_ids(verified, non_verified_partition['Applications'])
    evidence, evidence_source = catalog.verified_evidence(with_source=True)
    if not isinstance(evidence, dict) or evidence.keys() != verified.keys():
        raise ValueError('Verified evidence does not match verified partition membership')

    sources = []
    seen = set()
    matched = {}
    excluded = dict(nonVerifiedClient=0, nonVerifiedResource=0, nonVerifiedClientAndResource=0)
    receipts = {}
    with catalog.export_reader(batch=len(scope_chunks) + len(coverage_receipts) > 1) as read_raw:
        for path in sorted(scope_chunks):
            rows, source = read_export(catalog, path, lambda document: list(scope_rows(document)), read_raw=read_raw)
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

        for path in sorted(coverage_receipts):
            mode = RECEIPT_PATHS[path]
            aggregate, source = read_export(catalog, path, lambda document: receipt(document, mode), read_raw=read_raw)
            receipts[mode.lower()] = {'source': source, 'aggregate': aggregate}

    clients = {key[0] for key in matched}
    resources = {key[1] for key in matched}
    selection = 'none'
    if scope_chunks:
        selection = 'complete' if set(scope_chunks) == inventory else 'partial'
    report = {
        'format': 'TokenForgeVerifiedCoverage',
        'schemaVersion': 1,
        'catalog': {
            'commit': catalog.commit,
            'sources': [verified_source, non_verified_source, evidence_source],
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
    return report, verified, evidence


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
