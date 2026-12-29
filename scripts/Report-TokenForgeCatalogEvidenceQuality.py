#!/usr/bin/env python3
"""Measure retained evidence in exact local public catalog commits, offline."""

import argparse
import json
from pathlib import Path
import subprocess

from tokenforge_lib.catalog_evidence import snapshot
from tokenforge_lib.catalog_quality import expand_as_of, History


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, default=Path('.'))
    parser.add_argument('--catalog-commit', action='append', required=True, help='Full local commit ID, repeatable')
    parser.add_argument('--as-of', required=True, help='UTC timestamp or inclusive UTC calendar date')
    parser.add_argument('--max-age-days', type=int, default=30, help='Inclusive UTC calendar age (default 30)')
    args = parser.parse_args()
    try:
        as_of = expand_as_of(args.as_of)
        if args.max_age_days < 0:
            raise ValueError('Invalid age')
    except ValueError:
        parser.exit(1, 'error: expected a UTC as-of date or instant and nonnegative maximum age\n')
    try:
        history = History()
        snapshots = [snapshot(args.catalog_repo, commit, history, as_of, args.max_age_days)
                     for commit in sorted(set(args.catalog_commit))]
        report = {'format': 'TokenForgeCatalogEvidenceQuality', 'schemaVersion': 1,
                  'asOf': as_of, 'maxAgeDays': args.max_age_days, 'snapshots': snapshots,
                  'coverage': {'distinctCommits': len(snapshots), 'upstreamCompleteness': 'Unknown',
                               'scope': 'SuppliedPublicCatalogSnapshots'},
                  'history': history.summarize(as_of, args.max_age_days)}
        print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))
    except (ValueError, KeyError, AttributeError, TypeError, OSError, RecursionError, subprocess.TimeoutExpired):
        parser.exit(1, 'error: invalid or unavailable local public catalog\n')


if __name__ == '__main__':
    main()
