#!/usr/bin/env python3
"""Prioritize retained public catalog disagreements from exact local commits, offline."""

import argparse
from collections import Counter, defaultdict
from importlib import import_module
from itertools import pairwise
import json
from pathlib import Path
import re
import subprocess

quality = import_module('Report-TokenForgeCatalogEvidenceQuality')
ingest = import_module('Invoke-TokenForgePublicCatalogIngestion')
URLS = {name: f'https://raw.githubusercontent.com/{repo}/{branch}/{path}'
        for name, (repo, branch, path) in ingest.SOURCES.items()}
APP_EVIDENCE = ('PublishedGraph', 'PublishedLearn', 'PublishedGitHub', 'PublishedEntraDocs')
KNOWN_EVIDENCE = (*APP_EVIDENCE, 'PublishedMetadata', 'PublishedResource')


def describe_claim(index, source, claim):
    """Recognize only the source shapes projected in Public/Discovery.ps1."""
    evidence = claim.get('Evidence')
    role = 'Unknown'
    location = claim.get('Location')
    name = claim.get('SourceName')
    if source in URLS and location == URLS[source]:
        if source == 'roadtools' and name == 'ROADtoolsScopes' and evidence == 'PublishedMetadata':
            role = 'Client'
        elif source == 'microsoftApps' and name == location and evidence in APP_EVIDENCE:
            role = 'Application'
        elif source in ('roadtools', 'resources') and name == location and evidence == 'PublishedResource':
            role = 'Resource'
    return {'index': index, 'evidence': evidence if evidence in KNOWN_EVIDENCE else 'Other', 'role': role}


def name_pattern(values):
    folded = [' '.join(value.casefold().split()) for value in values]
    if len(set(folded)) == 1:
        return 'CaseOrWhitespace'
    stripped = {re.sub(r'[ ._-]', '', value) for value in folded}
    if len(stripped) == 1 and '' not in stripped:
        return 'SeparatorVariation'
    return 'DistinctLabels'


def prepare(timelines, history):
    """Join opaque variants to producer facts in memory. Never serialize their values."""
    requests = defaultdict(list)
    for row in timelines:
        app, field = row['appId'], row['field']
        for index, event in enumerate(row['events']):
            when = event['observedAt']
            event.update(appId=app, field=field, eventIndex=index,
                         precision='Unknown' if not when else 'Day' if len(when) == 10 else 'Instant')
            observations = event['observations']
            payload = '' if when else observations[0]['origins'][0]['version']
            variants = history.facts[app, field][when or '', payload]
            if field == 'Name' and event['conflict']:
                event['cause'] = name_pattern(variants)
            # Same stable origin ordering as History.summarize, including ties
            # when a single source supplies two different claims in one payload.
            ordered = sorted(variants.items(), key=lambda item: sorted(item[1]))
            for obs, (value, origins) in zip(observations, ordered, strict=True):
                if sorted(origins) != [(o['version'], o['source']) for o in obs['origins']]:
                    raise ValueError('Inconsistent quality history')
                for origin in obs['origins']:
                    commit = origin['version'].split('/')[0]
                    requests[commit].append((app, field, value, origin))
    return requests


def enrich(repo, snapshot, requests):
    """Read validated blobs again for claim-level detail absent from the quality output."""
    documents, hashes = quality.publisher.PublicCatalogReview(repo, snapshot['commit']).snapshot()
    if hashes != snapshot['sha256']:
        raise ValueError('Snapshot mismatch')
    verified, excluded = (doc['Applications'] for doc in documents[:2])
    locations = {stamp['url']: stamp['source'] for stamp in documents[1]['Upstream']}
    additions = {pin['appId']: pin for pin in snapshot['publicAdditions']['active']}
    for app, field, value, origin in requests:
        source = origin['source']
        _, version, *offset = origin['version'].split('/')
        origin['partition'] = 'Verified' if app in verified else 'NonVerified'
        origin['revisionScope'] = 'Unavailable'
        if field not in quality.CLAIM_FIELDS:
            continue
        record = verified[app] if app in verified else excluded[app]['CatalogRecord']
        payload = record['Records']['Discovery///']
        if version == 'previous':
            payload = payload['PreviousVersions'][int(offset[0])]
        elif source in snapshot['sources']:
            additive = source == 'microsoftApps' and app in additions
            pin = additions[app] if additive else snapshot['sources'][source]
            origin.update(revisionScope='Addition' if additive else 'SnapshotBaseline',
                          revision=pin['revision'])
        claims = payload['Attributes']['SourceClaims']
        matches = [describe_claim(i, source, claim) for i, claim in enumerate(claims)
                   if locations.get(claim.get('Location'), 'Other') == source
                   and quality.fact(field, claim.get(field), app) == value]
        if not matches:
            raise ValueError('Unmatched quality origin')
        origin['claims'] = matches
        if field == 'IsResourceCandidate':
            for match in matches:
                role = match['role']
                if role == 'Unknown':
                    match['projection'] = 'Unexplained'
                elif value != (role == 'Resource'):
                    match['projection'] = 'ContraryToRole'
                else:
                    match['projection'] = 'ResourceSignal' if value else 'RoleDefault'


def resource_review(event, origins):
    signals = defaultdict(set)
    defaults = set()
    for origin in origins:
        sources = signals[origin['version']]
        for claim in origin['claims']:
            if claim['projection'] == 'ResourceSignal':
                sources.add(origin['source'])
            elif claim['projection'] == 'RoleDefault':
                defaults.add(claim['role'])
            else:
                event['uncertainty'].append('FlagOutsideProjection')
                event['cause'] = 'UnexplainedFlag'
                return 'P1', 'Trace non-default flags to source records and check for an explicit contrary assertion.'
    event.update(cause='RoleDefaultAndResource', defaultRoles=sorted(defaults),
                 resourceSources=sorted(set.union(*signals.values())))
    if all(len(sources) > 1 for sources in signals.values()):
        return 'P3', 'Verify both resource projections and preserve role distinctions in reconciliation.'
    return 'P2', 'Check resource edges or identifiers and confirm client and application defaults separately.'


def classify(event):
    origins = [origin for obs in event['observations'] for origin in obs['origins']]
    claims = [claim for origin in origins for claim in origin.get('claims', [])]
    versions = {origin['version'] for origin in origins}
    together = set.intersection(*({o['version'] for o in obs['origins']} for obs in event['observations']))
    historical = all('/previous/' in v or '/audience/' in v for v in versions)
    flags = []
    if historical:
        flags.append('HistoryOnly')
    if together != versions:
        flags.append('VariantsSplitAcrossPayloads')
    if event['precision'] != 'Instant':
        flags.append('LimitedTimePrecision')
    if event['freshness'] != 'Fresh':
        flags.append(event['freshness'])
    if any(o['revisionScope'] == 'Unavailable' for o in origins):
        flags.append('NoClaimRevision')
    if any(c['role'] == 'Unknown' for c in claims):
        flags.append('UnknownRole')
    event.update(uncertainty=flags, sources=sorted({o['source'] for o in origins}),
                 evidenceTypes=sorted({c['evidence'] for c in claims}))
    confidence = 'High'
    if 'NoClaimRevision' in flags or event['precision'] != 'Instant' or together != versions:
        confidence = 'Medium'
    if not together or 'UnknownRole' in flags or event['freshness'] in ('Future', 'Unknown'):
        confidence = 'Low'

    priority = 'P1'
    action = 'Compare pinned payloads and verify field-specific evidence before selecting a value.'
    field = event['field']
    if field == 'IsResourceCandidate':
        priority, action = resource_review(event, origins)
        if event['cause'] == 'UnexplainedFlag':
            confidence = 'Low'
    elif field == 'Name':
        if event['cause'] == 'DistinctLabels':
            action = 'Review the pinned labels and naming history for aliases or misattribution.'
        else:
            priority = 'P2'
            action = 'Compare exact spelling and word boundaries before proposing an alias.'
    else:
        event['cause'] = 'OtherFieldDifference'
    if confidence == 'Low' or together != versions:
        priority = 'P1'
        action = 'Verify provenance and timing first. ' + action
    elif historical:
        priority = 'P3'
        action = 'Trace the historical revision before comparing current claims. ' + action
    event.update(priority=priority, action=action, classificationConfidence=confidence)


def attribution(event):
    # Ignore commit repetition and payload positions. A role or evidence
    # channel may change even when the set of opaque variants stays fixed.
    return {(obs['variant'], origin['source'], claim.get('evidence'), claim.get('role'))
            for obs in event['observations'] for origin in obs['origins']
            for claim in origin.get('claims', [{}])}


def compare_events(row):
    """Compare adjacent ordered observations, including those with multiple variants."""
    events = row['events']
    instant_days = {e['observedAt'][:10] for e in events if e['precision'] == 'Instant'}
    ordered = []
    for event in events:
        if not event['observedAt'] or event['observedAt'] in instant_days:
            event['orderExcluded'] = 'Undated' if not event['observedAt'] else 'OverlapsInstant'
        else:
            ordered.append(event)
    for before, after in pairwise(ordered):
        old, new = ({o['variant'] for o in e['observations']} for e in (before, after))
        if old == new:
            kind = 'Unchanged' if attribution(before) == attribution(after) else 'AttributionOnly'
        elif old < new:
            kind = 'Expanded'
        elif old > new:
            kind = 'Contracted'
        else:
            kind = 'Replaced' if old.isdisjoint(new) else 'PartialTurnover'
        yield {'appId': row['appId'], 'field': row['field'], 'fromEvent': before['eventIndex'],
               'toEvent': after['eventIndex'], 'kind': kind}


def report(repo, commits, as_of, days):
    as_of = quality.observation(as_of)
    if len(as_of) == 10:
        as_of += 'T23:59:59.9999999Z'
    if days < 0:
        raise ValueError('Invalid age')
    history = quality.History()
    snapshots = [quality.snapshot(repo, pin, history, as_of, days) for pin in sorted(set(commits))]
    summary = history.summarize(as_of, days)
    timelines = summary['differingFacts']
    requests = prepare(timelines, history)
    for snapshot in snapshots:
        enrich(repo, snapshot, requests[snapshot['commit']])

    conflicts, others, changes, repeats = [], [], [], []
    for row in timelines:
        for comparison in compare_events(row):
            (repeats if comparison['kind'] == 'Unchanged' else changes).append(comparison)
        for event in row['events']:
            if event['conflict']:
                classify(event)
                conflicts.append(event)
            else:
                others.append(event)
    conflicts.sort(key=lambda e: (e['priority'], e['appId'], e['field'], e['eventIndex']))
    by_field = Counter(e['field'] for e in conflicts)
    if len(conflicts) != summary['conflictCount'] or by_field != summary['conflictsByField']:
        raise ValueError('Incomplete disagreement coverage')
    counts = {'disagreements': len(conflicts), 'applications': len({e['appId'] for e in conflicts}),
              'differingFacts': len(timelines), 'otherEvents': len(others),
              'longitudinalChanges': len(changes), 'changesByKind': Counter(c['kind'] for c in changes),
              'variantSetChanges': sum(c['kind'] != 'AttributionOnly' for c in changes),
              'changesByField': Counter(c['field'] for c in changes), 'unchangedComparisons': len(repeats),
              'excludedFromOrdering': sum('orderExcluded' in e for e in conflicts + others),
              'bySources': Counter('+'.join(e['sources']) for e in conflicts),
              'byEvidenceTypes': Counter('+'.join(e['evidenceTypes']) or 'None' for e in conflicts),
              'byDefaultRoles': Counter('+'.join(e['defaultRoles']) for e in conflicts if 'defaultRoles' in e),
              'byResourceSources': Counter('+'.join(e['resourceSources']) or 'None'
                                           for e in conflicts if 'resourceSources' in e)}
    for key in ('field', 'priority', 'cause', 'precision', 'freshness', 'classificationConfidence'):
        counts['by' + key[0].upper() + key[1:]] = Counter(e[key] for e in conflicts)
    return {'format': 'TokenForgeCatalogDisagreements', 'schemaVersion': 1, 'asOf': as_of,
            'maxAgeDays': days, 'snapshots': snapshots, 'summary': counts,
            'disagreements': conflicts, 'otherEvents': others, 'longitudinalChanges': changes,
            'unchangedComparisons': repeats,
            'limits': ['Only differing facts in supplied snapshots and embedded history are covered.',
                       'Recorded times do not prove simultaneous source observations or truth.',
                       'Snapshot baselines do not attest individual claim revisions.',
                       'Confidence concerns classification only. No finding authorizes a waiver or edit.']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, default=Path('.'))
    parser.add_argument('--catalog-commit', action='append', required=True, help='Full local commit ID, repeatable')
    parser.add_argument('--as-of', required=True, help='UTC timestamp or inclusive UTC calendar date')
    parser.add_argument('--max-age-days', type=int, default=30)
    args = parser.parse_args()
    try:
        result = report(args.catalog_repo, args.catalog_commit, args.as_of, args.max_age_days)
        print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
    except (ValueError, KeyError, IndexError, AttributeError, TypeError, OSError, RecursionError,
            subprocess.TimeoutExpired):
        parser.exit(1, 'error: check parameters and local public catalog availability and validity\n')


if __name__ == '__main__':
    main()
