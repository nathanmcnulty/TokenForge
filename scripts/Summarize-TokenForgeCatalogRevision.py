#!/usr/bin/env python3
"""Summarize published evidence changes between two exact local catalog commits."""

import argparse
import json
from pathlib import Path
import subprocess

from tokenforge_offline_catalog import (
    CATALOG_PATHS, DISCLAIMER, SUPPLEMENTAL_SCOPE_PATH, WEEKLY_SCOPE_PATH, OfflineCatalog,
    canonical, claim_ledger, decode, pinned_unresolved_cases, read_export, regular_files, scope_rows,
)


def snapshot(catalog):
    files = regular_files(catalog)
    if set(CATALOG_PATHS) - files:
        raise ValueError('Pinned catalog partitions and evidence must be regular files')
    verified = catalog.partition(True)['Applications']
    excluded = catalog.partition(False)['Applications']
    ledger = claim_ledger(verified, excluded)
    evidence = catalog.verified_evidence()
    if not isinstance(evidence, dict) or evidence.keys() != verified.keys():
        raise ValueError('Verified evidence does not match verified partition membership')
    inventory = {path for path in files
                 if WEEKLY_SCOPE_PATH.fullmatch(path) or SUPPLEMENTAL_SCOPE_PATH.fullmatch(path)}
    return verified, excluded, ledger, evidence, inventory


def observations(catalog, inventory, selection):
    paths = sorted(inventory) if selection is None else sorted(selection)
    if len(paths) != len(set(paths)) or set(paths) - inventory:
        raise ValueError('Select distinct committed weekly or supplemental scope export paths')

    rows = {}
    sources = []
    for path in paths:
        entries, source = read_export(catalog, path, lambda document: list(scope_rows(document)))
        sources.append(source)
        for key, row in entries:
            if key in rows:
                raise ValueError(f'Duplicate public observation in {path}')
            rows[key] = {**row, 'SourcePath': path}
    status = 'missing' if not inventory else 'complete' if set(paths) == inventory else 'partial'
    return rows, {'status': status, 'availablePaths': sorted(inventory), 'sources': sources}


def summarize(baseline, current, baseline_paths, current_paths):
    old_verified, old_excluded, old_claims, _, old_inventory = snapshot(baseline)
    verified, excluded, claims, evidence, inventory = snapshot(current)
    old_rows, old_exports = observations(baseline, old_inventory, baseline_paths)
    new_rows, new_exports = observations(current, inventory, current_paths)
    complete = old_exports['status'] == new_exports['status'] == 'complete'

    changes = []
    for app_id in sorted(old_claims.keys() | claims.keys()):
        before = set(map(canonical, old_claims.get(app_id, ())))
        after = set(map(canonical, claims.get(app_id, ())))
        if before != after:
            changes.append({'appId': app_id, 'removedClaims': list(map(decode, sorted(before - after))),
                            'addedClaims': list(map(decode, sorted(after - before)))})

    unresolved = [{'appId': app_id, 'source': 'applications.non-verified.json',
                   'disposition': row['Disposition'], 'reason': row.get('Reason'),
                   'evidence': row.get('Evidence')}
                  for app_id, row in sorted(excluded.items())
                  if row.get('Disposition') in ('Pending', 'Unresolved')]
    unresolved.extend({'appId': app_id, 'source': 'discovery-coverage-issue-151.json',
                       'status': case['status'], 'issue': case['issue']}
                      for app_id, case in pinned_unresolved_cases(current.commit).items()
                      if app_id not in verified)
    return {
        'format': 'TokenForgeCatalogRevisionSummary', 'schemaVersion': 1,
        'baselineCommit': baseline.commit, 'currentCommit': current.commit,
        'verifiedPromotions': [{'appId': app_id, 'evidence': evidence[app_id]}
                               for app_id in sorted(verified.keys() & old_excluded.keys())],
        'newVerifiedApplications': [{'appId': app_id, 'evidence': evidence[app_id]}
                                    for app_id in sorted(verified.keys() - old_verified.keys()
                                                         - old_excluded.keys())],
        'publishedClaimChanges': changes,
        'scopeExports': {'baseline': old_exports, 'current': new_exports, 'disclaimer': DISCLAIMER,
                         'newlyPublishedObservations': [new_rows[key] for key in sorted(new_rows.keys() - old_rows.keys())]
                         if complete else None},
        'unresolvedCases': sorted(unresolved, key=lambda row: (row['appId'], row['source'])),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, default=Path('.'))
    parser.add_argument('--baseline-commit', required=True, help='Full baseline catalog commit SHA')
    parser.add_argument('--current-commit', required=True, help='Full current catalog commit SHA')
    for side in ('baseline', 'current'):
        parser.add_argument(f'--{side}-scope-chunk', action='append',
                            help=f'Committed {side} scope export path, repeatable. Default: all pinned exports.')
    args = parser.parse_args()
    try:
        report = summarize(OfflineCatalog(args.catalog_repo, args.baseline_commit),
                           OfflineCatalog(args.catalog_repo, args.current_commit),
                           args.baseline_scope_chunk, args.current_scope_chunk)
        print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))
    except (ValueError, KeyError, AttributeError, TypeError, OSError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f'error: {exc}\n')


if __name__ == '__main__':
    main()
