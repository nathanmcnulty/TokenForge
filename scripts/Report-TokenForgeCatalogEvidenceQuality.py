#!/usr/bin/env python3
"""Measure retained evidence in exact local public catalog commits, offline."""

import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess

from tokenforge_lib.catalog_quality import (
    CLAIM_FIELDS, EVIDENCE_FIELDS, History, discovery_history, evidence_history, expand_as_of,
    freshness, load_quality_snapshot, observation, source_counts,
)


def partition_summary(rows, evidence, history, ref, locations, as_of, days):
    fields = Counter(dict.fromkeys(CLAIM_FIELDS + EVIDENCE_FIELDS, 0))
    ages = {name: Counter(dict.fromkeys(('Fresh', 'Stale', 'Future', 'Unknown'), 0))
            for name in ('discovery', 'evidence', 'audienceReview')}
    previous = with_claims = with_evidence = 0
    for app, row in rows.items():
        if history.claims is not None:
            history.partitions[ref, app] = 'Verified' if evidence is not None else 'NonVerified'
        record = (row if evidence is not None else row['CatalogRecord'])['Records']['Discovery///']
        obs = evidence[app] if evidence is not None else row.get('Evidence') or {}
        seen, claims, versions = discovery_history(history, app, record, ref, locations)
        observed, reviewed, facts = evidence_history(history, app, obs, ref)
        fields.update(claims | facts)
        previous += versions
        with_claims += bool(record['Attributes'].get('SourceClaims'))
        with_evidence += bool(obs)
        for key, when in (('discovery', seen), ('evidence', observed), ('audienceReview', reviewed)):
            ages[key][freshness(when, as_of, days)] += 1
    return {'applications': len(rows), 'previousDiscoveryVersions': previous,
            'withSourceClaims': with_claims, 'withEvidence': with_evidence,
            'withExplicitField': fields, 'freshness': ages}


def snapshot(repo, commit, history, as_of, days):
    documents, hashes, ledger, stamps = load_quality_snapshot(repo, commit)
    verified, excluded, evidence = (doc['Applications'] for doc in documents)
    baseline = documents[1]
    additions = stamps['microsoftApps']['additions']
    locations = {stamp['url']: name for name, stamp in stamps.items()}
    if len(locations) != len(stamps) or not all(isinstance(url, str) and url for url in locations):
        raise ValueError('Invalid source locations')

    sources = {}
    for name, stamp in stamps.items():
        expected, count = source_counts(stamp, ledger)
        checked = observation(stamp.get('checkedAt'))
        sources[name] = {'revision': stamp['revision'], 'sha256': stamp['sha256'],
                         'checkedAt': checked, 'freshness': freshness(checked, as_of, days),
                         'publishedBaselineIds': expected, 'retainedBaselineIds': count,
                         'countsMatch': count == expected if expected is not None else None}

    indexed = 'PublicAdditions' in baseline
    pins = [{'appId': app, 'admissionPartition': 'NonVerified', 'admissionDisposition': 'Pending',
             'currentPartition': 'Verified' if app in verified else 'NonVerified',
             **{key: pin[key] for key in ('baseSha256', 'revision', 'sha256', 'claimsSha256')}}
            for app, pin in sorted(additions.items())]
    return {
        'commit': commit, 'sha256': hashes, 'sources': sources,
        'publicAdditions': {'source': 'microsoftApps', 'indexPresent': indexed,
                            'recoveredFromEvidence': 0 if indexed else len(pins),
                            'superseded': len(baseline['PublicAdditions']) - len(pins) if indexed else 0,
                            'active': pins},
        'partitions': {
            'Verified': partition_summary(verified, evidence, history, commit, locations, as_of, days),
            'NonVerified': partition_summary(excluded, None, history, commit, locations, as_of, days),
        },
    }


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
