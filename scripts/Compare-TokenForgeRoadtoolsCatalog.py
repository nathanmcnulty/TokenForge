#!/usr/bin/env python3
"""Compare a pinned public ROADtools capture with a local TokenForge catalog."""

import argparse
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True

from tokenforge_lib.observed_audit import build_token_inventory_with_catalog
from tokenforge_offline_catalog import OfflineCatalog, app_id_is_canonical, canonical, claim_ledger, decode
from tokenforge_public_membership import ZERO_ID
from tokenforge_lib.review_files import SHA256, file_bytes

SOURCE_URL = ('https://raw.githubusercontent.com/dirkjanm/ROADtools/master/'
              'roadtx/roadtools/roadtx/firstpartyscopes.json')
METADATA = {'Name': 'name', 'PublicClient': 'public_client', 'Foci': 'foci', 'RedirectUris': 'redirect_uris'}
RETAINED_METADATA = {field: field for field in METADATA}
MAX_CAPTURE = 8 * 1024 * 1024
DETAIL_LIMIT = 25


def read_capture(stamps, path):
    roadtools = [row for row in stamps if row['source'] == 'roadtools']
    stamp = roadtools[0] if len(roadtools) == 1 else {}
    revision, sha256 = stamp.get('revision'), stamp.get('sha256')
    if (stamp.get('url') != SOURCE_URL
            or not isinstance(revision, str) or not re.fullmatch(r'[0-9a-f]{40}', revision)
            or not isinstance(sha256, str) or not SHA256.fullmatch(sha256)):
        raise ValueError('Expected one pinned ROADtools upstream designation')
    pin = {'url': SOURCE_URL, 'revision': revision, 'sha256': sha256}
    return pin, decode(file_bytes(path, MAX_CAPTURE, sha256))


def guid(value, *, allow_zero=False):
    normalized = value.lower()
    if not app_id_is_canonical(normalized) and not (allow_zero and normalized == ZERO_ID):
        raise ValueError('Invalid application or resource GUID')
    return normalized


def guid_rows(rows, *, allow_zero=False):
    seen = set()
    for key, value in rows.items():
        normalized = guid(key, allow_zero=allow_zero)
        if normalized in seen:
            raise ValueError('Duplicate normalized application or resource GUID')
        seen.add(normalized)
        if normalized != ZERO_ID:
            yield normalized, value


def strings(values):
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise ValueError('Expected an array of strings')
    return sorted(set(values))


def scope_list(values):
    scopes = strings(values)
    if any(not scope.strip() for scope in scopes):
        raise ValueError('Named scopes must not be empty or whitespace-only')
    return tuple(scopes)


def add_metadata(fields, app, record, mapping):
    for field, key in mapping.items():
        if key in record:
            value = strings(record[key]) if field == 'RedirectUris' else record[key]
            fields[field][app].add(canonical(value))


def raw_projection(data):
    pairs = {}
    fields = defaultdict(lambda: defaultdict(set))
    for app, record in guid_rows(data['apps'], allow_zero=True):
        add_metadata(fields, app, record, METADATA)
        for resource, scopes in guid_rows(record['scopes']):
            pairs[app, resource] = {scope_list(scopes)}
    identifiers = {(guid(resource), uri) for uri, resource in data['resourceidentifiers'].items()}
    return pairs, fields, identifiers


def retained_projection(ledger):
    pairs = defaultdict(set)
    fields = defaultdict(lambda: defaultdict(set))
    identifiers = set()
    for app, claims in ledger.items():
        for claim in claims:
            if claim['Location'] != SOURCE_URL:
                continue
            if claim['Evidence'] == 'PublishedMetadata' and claim['SourceName'] == 'ROADtoolsScopes':
                add_metadata(fields, app, claim, RETAINED_METADATA)
                for grant in claim.get('Grants', []):
                    pair = app, guid(grant['ResourceId'])
                    pairs[pair].add(scope_list(grant['Scopes']) if 'Scopes' in grant else None)
            elif claim['Evidence'] == 'PublishedResource' and claim['SourceName'] == SOURCE_URL:
                identifiers.update((app, uri) for uri in strings(claim.get('IdentifierUris', [])))
    return pairs, fields, identifiers


def counts(left, right, left_name, right_name):
    return {left_name: len(left), right_name: len(right), 'overlap': len(left & right),
            left_name + 'Only': len(left - right), right_name + 'Only': len(right - left)}


def named(variants):
    return {scope for values in variants if values is not None for scope in values}


def tuples(pairs):
    return {(*pair, scope) for pair, variants in pairs.items() for scope in named(variants)}


def sample(values):
    return {'total': len(values), 'values': sorted(values)[:DETAIL_LIMIT]}


def metadata_sample(field, variants):
    values = [decode(value) for value in sorted(variants)[:DETAIL_LIMIT]]
    if field == 'RedirectUris':
        values = [sample(uris) | {'truncated': len(uris) > DETAIL_LIMIT} for uris in values]
    return {'total': len(variants), 'truncated': len(variants) > DETAIL_LIMIT, 'values': values}


def pair_detail(pair, raw, retained, observed, eligible):
    raw_shapes, retained_shapes = raw.get(pair, set()), retained.get(pair, set())
    left, right = named(raw_shapes), named(retained_shapes)
    comparison = {'pairPresence': {'raw': pair in raw, 'retained': pair in retained},
                  'namedScopes': counts(left, right, 'raw', 'retained'),
                  'rawOnlyScopes': sample(left - right), 'retainedOnlyScopes': sample(right - left),
                  'scopeLists': {label: {'missingScopesField': None in shapes,
                                         'explicitEmptyList': () in shapes, 'distinctLists': len(shapes)}
                                 for label, shapes in [('raw', raw_shapes), ('retained', retained_shapes)]}}
    overlap = None
    if eligible:
        token_scopes = observed.get(pair, set())
        overlap = {'observedPair': pair in observed,
                   'rawComparison': counts(left, token_scopes, 'raw', 'observed'),
                   'retainedComparison': counts(right, token_scopes, 'retained', 'observed'),
                   'observedOnlyVsRaw': sample(token_scopes - left),
                   'rawOnlyVsObserved': sample(left - token_scopes)}
    return {'resourceId': pair[1], 'sourceParity': comparison, 'verifiedObservationOverlap': overlap}


def build_report(catalog, capture, app_id=None, resource_id=None):
    nonverified = catalog.partition(False)
    pin, data = read_capture(nonverified['Upstream'], capture)
    inventory, verified, _ = build_token_inventory_with_catalog(catalog)
    raw, raw_fields, raw_ids = raw_projection(data)
    retained, retained_fields, retained_ids = retained_projection(claim_ledger(verified, nonverified['Applications']))

    raw_tuples, retained_tuples = tuples(raw), tuples(retained)
    scope_exports = inventory['scopeExports']
    observed, records = defaultdict(set), Counter()
    for row in scope_exports['observations']:
        pair = row['ClientId'], row['ResourceId']
        observed[pair].update(row['Scopes'])
        records[pair] += 1
    observed_tuples = {(*pair, scope) for pair, values in observed.items() for scope in values}

    def both_verified(pair):
        return pair[0] in verified and pair[1] in verified

    raw_verified = {pair for pair in raw if both_verified(pair)}
    retained_verified = {pair for pair in retained if both_verified(pair)}
    metadata, field_detail = {}, {}
    for field in METADATA:
        left, right = raw_fields[field], retained_fields[field]
        common = left.keys() & right.keys()
        metadata[field] = {'raw': len(left), 'retained': len(right),
                           'matchingApps': sum(left[app] == right[app] for app in common),
                           'differentApps': sum(left[app] != right[app] for app in common),
                           'rawOnlyApps': len(left.keys() - right.keys()),
                           'retainedOnlyApps': len(right.keys() - left.keys())}
        if app_id and left.get(app_id) != right.get(app_id):
            field_detail[field] = {
                label: metadata_sample(field, values)
                for label, values in [('raw', left.get(app_id, set())), ('retained', right.get(app_id, set()))]
            }

    report = {
        'format': 'TokenForgeRoadtoolsCatalogComparison', 'schemaVersion': 1,
        'catalogCommit': catalog.commit, 'roadtoolsCapture': pin,
        'sourceParity': {
            'pairs': counts(raw.keys(), retained.keys(), 'raw', 'retained'),
            'namedScopeTuples': counts(raw_tuples, retained_tuples, 'raw', 'retained'),
            'sharedPairsWithDifferentScopeLists': sum(raw[pair] != retained[pair] for pair in raw.keys() & retained.keys()),
            'appMetadata': metadata,
            'resourceIdentifierUriPairs': counts(raw_ids, retained_ids, 'raw', 'retained'),
        },
        'verifiedObservationOverlap': {
            'disclaimer': scope_exports['disclaimer'],
            'observationRecords': scope_exports['matchedObservationCount'],
            'signatureValidatedRecords': sum(row['SignatureValidated'] for row in scope_exports['observations']),
            'excludedObservationRecords': scope_exports['excludedObservationCount'],
            'rawComparison': {
                'pairs': counts(raw_verified, observed.keys(), 'raw', 'observed'),
                'namedScopeTuples': counts({row for row in raw_tuples if row[:2] in raw_verified},
                                           observed_tuples, 'raw', 'observed'),
            },
            'retainedComparison': {
                'pairs': counts(retained_verified, observed.keys(), 'retained', 'observed'),
                'namedScopeTuples': counts({row for row in retained_tuples if row[:2] in retained_verified},
                                           observed_tuples, 'retained', 'observed'),
            },
        },
    }
    if app_id:
        candidates = {pair for pair in raw.keys() | retained.keys() | observed.keys() if pair[0] == app_id}
        if resource_id:
            candidates &= {(app_id, resource_id)}
        else:
            candidates = {
                pair for pair in candidates
                if raw.get(pair) != retained.get(pair)
                or (both_verified(pair) and ((pair in raw) != (pair in observed)
                                             or named(raw.get(pair, ())) != observed.get(pair, set())))
            }
        details = []
        for pair in sorted(candidates)[:DETAIL_LIMIT]:
            detail = pair_detail(pair, raw, retained, observed, both_verified(pair))
            if detail['verifiedObservationOverlap'] is not None:
                detail['verifiedObservationOverlap']['observationRecords'] = records[pair]
            details.append(detail)
        identifier_id = resource_id or app_id
        left = {uri for app, uri in raw_ids if app == identifier_id}
        right = {uri for app, uri in retained_ids if app == identifier_id}
        report['detail'] = {
            'appId': app_id, 'resourceId': resource_id, 'appMetadataDifferences': field_detail,
            'resourceIdentifierUriDifferences': {
                'resourceId': identifier_id, 'rawOnly': sample(left - right), 'retainedOnly': sample(right - left),
            },
            'matchingPairs': len(candidates), 'pairs': details,
        }
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, required=True)
    parser.add_argument('--catalog-commit', required=True, help='Full trusted local catalog commit')
    parser.add_argument('--roadtools-capture', type=Path, required=True)
    parser.add_argument('--app-id', help='Show differences for this exact client AppId')
    parser.add_argument('--resource-id', help='Show this exact pair, including when it matches')
    args = parser.parse_args()
    if args.resource_id and not args.app_id:
        parser.error('--resource-id requires --app-id')
    for value in (args.app_id, args.resource_id):
        if value is not None and not app_id_is_canonical(value):
            parser.error('Detail selectors must be canonical nonzero GUIDs')
    try:
        env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        catalog = OfflineCatalog(args.catalog_repo, args.catalog_commit, git_env=env)
        report = build_report(catalog, args.roadtools_capture, args.app_id, args.resource_id)
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, subprocess.TimeoutExpired) as error:
        print(f'ROADtools comparison refused: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
