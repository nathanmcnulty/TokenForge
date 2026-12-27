#!/usr/bin/env python3
"""Measure retained evidence in exact local public catalog commits, offline."""

import argparse
from collections import Counter, defaultdict
from datetime import date
from importlib import import_module
import json
from pathlib import Path
import re
import subprocess
from uuid import UUID

from tokenforge_offline_catalog import claim_ledger, utc_timestamp

publisher = import_module('Publish-TokenForgePublicCatalog')
delta = import_module('Diff-TokenForgePublicCatalog')
CLAIM_FIELDS = ('Name', 'OwnerTenantId', 'PublicClient', 'IsResourceCandidate')
EVIDENCE_FIELDS = ('OwnerOutsideTargetTenant', 'SignInAudience')
AUDIENCES = ('AzureADMyOrg', 'AzureADMultipleOrgs', 'AzureADandPersonalMicrosoftAccount',
             'PersonalMicrosoftAccount')


def observation(value):
    if value is None:
        return None
    if isinstance(value, str) and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', value):
        return date.fromisoformat(value).isoformat()
    return utc_timestamp(value) + 'Z'


def freshness(when, as_of, days):
    if when is None:
        return 'Unknown'
    if when > as_of:
        return 'Future'
    age = date.fromisoformat(as_of[:10]) - date.fromisoformat(when[:10])
    return 'Fresh' if age.days <= days else 'Stale'


def fact(field, value, app):
    if value is None:
        return None
    if field in ('PublicClient', 'IsResourceCandidate', 'OwnerOutsideTargetTenant'):
        if type(value) is not bool:
            raise ValueError('Invalid flag')
        return value
    if not isinstance(value, str):
        raise ValueError('Invalid text')
    if not value.strip():
        return None
    if field == 'Name':
        try:
            if UUID(value.strip()) == UUID(app):
                return None
        except ValueError:
            pass
    if field == 'OwnerTenantId':
        owner = UUID(value)
        return str(owner) if owner.int else None
    if field == 'SignInAudience' and value not in AUDIENCES:
        raise ValueError('Invalid audience')
    return value


class History:
    """Group explicit facts by observation time, never by commit or ingestion time."""

    def __init__(self):
        self.facts = defaultdict(lambda: defaultdict(lambda: defaultdict(set)))

    def add(self, app, field, value, when, version, source):
        value = fact(field, value, app)
        if value is None:
            return False
        # Unknown dates can support disagreement inside one payload only.
        key = (when or '', '' if when else version)
        self.facts[app, field][key][value].add((version, source))
        return True

    def summarize(self, as_of, days):
        timelines = []
        conflicts = Counter()
        for (app, field), groups in sorted(self.facts.items()):
            if len({value for variants in groups.values() for value in variants}) < 2:
                continue
            labels = {}
            events = []
            for (when, _), variants in sorted(groups.items()):
                if len(variants) > 1:
                    conflicts[field] += 1
                # Opaque labels are scoped to one app and field. No value hashes.
                observations = []
                for value, origins in sorted(variants.items(), key=lambda pair: sorted(pair[1])):
                    observations.append({'variant': labels.setdefault(value, len(labels) + 1),
                                         'origins': [{'version': v, 'source': s} for v, s in sorted(origins)]})
                events.append({'observedAt': when or None, 'freshness': freshness(when or None, as_of, days),
                               'conflict': len(variants) > 1,
                               'observations': observations})
            timelines.append({'appId': app, 'field': field, 'events': events})
        return {'conflictCount': sum(conflicts.values()), 'conflictsByField': dict(conflicts),
                'differingFacts': timelines}


def discovery_history(history, app, record, ref, locations):
    previous = record.get('PreviousVersions', [])
    if not isinstance(previous, list):
        raise ValueError('Invalid history')

    def observe(payload, version, first_key):
        when = observation(payload.get('LastSeenAt'))
        first = observation(payload.get(first_key))
        if first and when and first > when:
            raise ValueError('Reversed observation interval')
        attrs = payload['Attributes']
        if attrs.get('AppId', app).lower() != app:
            raise ValueError('Mismatched discovery record')
        claims = attrs.get('SourceClaims')
        if claims is None:
            claims = []
        if not isinstance(claims, list):
            raise ValueError('Invalid source claims')
        present = set()
        for claim in claims:
            source = locations.get(claim.get('Location'), 'Other')
            for field in CLAIM_FIELDS:
                if history.add(app, field, claim.get(field), when, version, source):
                    present.add(field)
        return when, present

    for index, payload in enumerate(previous):
        observe(payload, f'{ref}/previous/{index}', 'FirstSeenAt')
    when, present = observe(record, ref + '/current', 'CurrentVersionFirstSeenAt')
    return when, present, len(previous)


def evidence_history(history, app, evidence, ref):
    when = observation(evidence.get('ObservedAtUtc'))
    present = set()
    if history.add(app, 'OwnerOutsideTargetTenant', evidence.get('OwnerOutsideTargetTenant'),
                   when, ref + '/evidence', 'Evidence'):
        present.add('OwnerOutsideTargetTenant')
    reviews = evidence.get('SignInAudienceReviewHistory', [])
    if not isinstance(reviews, list):
        raise ValueError('Invalid audience history')
    for index, entry in enumerate(reviews):
        history.add(app, 'SignInAudience', entry['Value'], observation(entry['Review']['ObservedOn']),
                    f'{ref}/audience/{index}', 'AudienceReview')
    review = evidence.get('SignInAudienceReview')
    audience_date = observation(review['ObservedOn']) if review is not None else None
    # apply_case can replace the audience and its evidence IDs while leaving
    # a previous review in place. The IDs carry no observation date.
    if evidence.get('AudienceReviewedEvidenceIds'):
        audience_date = None
    if history.add(app, 'SignInAudience', evidence.get('SignInAudience'), audience_date,
                   ref + '/audience', 'AudienceReview' if audience_date else 'Evidence'):
        present.add('SignInAudience')
    elif review is not None:
        raise ValueError('Audience review without a value')
    return when, audience_date, present


def partition_summary(rows, evidence, history, ref, locations, as_of, days):
    fields = Counter(dict.fromkeys(CLAIM_FIELDS + EVIDENCE_FIELDS, 0))
    ages = {name: Counter(dict.fromkeys(('Fresh', 'Stale', 'Future', 'Unknown'), 0))
            for name in ('discovery', 'evidence', 'audienceReview')}
    previous = with_claims = with_evidence = 0
    for app, row in rows.items():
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
    documents, hashes = publisher.PublicCatalogReview(repo, commit).snapshot()
    verified, excluded, evidence = (doc['Applications'] for doc in documents)
    ledger = claim_ledger(verified, excluded)
    baseline = documents[1]
    stamps = delta.pinned_sources(baseline)
    microsoft = stamps['microsoftApps']
    delta.validate_additions(microsoft, ledger)
    additions = microsoft['additions']
    locations = {stamp['url']: name for name, stamp in stamps.items()}
    if len(locations) != len(stamps) or not all(isinstance(url, str) and url for url in locations):
        raise ValueError('Invalid source locations')

    sources = {}
    for name, stamp in stamps.items():
        expected = stamp.get('currentIdCount')
        if expected is not None and (type(expected) is not int or expected < 0):
            raise ValueError('Invalid source count')
        count = sum(app not in stamp['additions'] and any(c.get('Location') == stamp['url'] for c in claims or [])
                    for app, claims in ledger.items())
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
        as_of = observation(args.as_of)
        if len(as_of) == 10:
            as_of += 'T23:59:59.9999999Z'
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
