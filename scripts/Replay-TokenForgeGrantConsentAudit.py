#!/usr/bin/env python3
"""Replay minimized, operator-reviewed Entra grant and consent audit evidence."""

import argparse
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import re

from tokenforge_offline_catalog import app_id_is_canonical, decode


FORMAT = 'TokenForgeGrantConsentAuditInput'
ACTIVITIES = ('Add delegated permission grant', 'Consent to application')
REMOVE = 'Remove delegated permission grant'
COMMON_FIELDS = {'Activity', 'ObservedAt', 'Result', 'ClientAppId', 'ResourceAppId'}
FIELDS_V1 = COMMON_FIELDS | {'GrantedScopes'}
FIELDS_V2 = COMMON_FIELDS | {'GrantId', 'ScopesBefore', 'ScopesAfter'}
MAX_BYTES = 1024 * 1024
MAX_EVENTS = 5000
UTC = re.compile(r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,7}))?(?:Z|\+00:00)')
SCOPE = re.compile(r'[A-Za-z0-9_.-]{1,256}')
GRANT_ID = re.compile(r'[A-Za-z0-9_./+=-]{1,256}')


def observed_at(value):
    match = UTC.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError('Expected a UTC event timestamp')
    datetime.fromisoformat(match[1])
    return match[1] + '.' + (match[2] or '').ljust(7, '0') + 'Z'


def normalize_scopes(scopes, minimum):
    if scopes is None:
        return None
    if (not isinstance(scopes, list) or not minimum <= len(scopes) <= 256
            or not all(isinstance(scope, str) and SCOPE.fullmatch(scope) for scope in scopes)
            or len(set(scopes)) != len(scopes)):
        raise ValueError('Invalid granted scope list')
    return tuple(sorted(scopes))


def normalize_event(row, version, activities):
    fields = FIELDS_V1 if version == 1 else FIELDS_V2
    if not isinstance(row, dict) or row.keys() != fields or row['Activity'] not in activities:
        raise ValueError('Unexpected audit event fields or activity')
    timestamp = observed_at(row['ObservedAt'])
    result = row['Result']
    if result not in ('success', 'failure', 'timeout', 'unknown'):
        raise ValueError('Unexpected audit event result')
    client = row['ClientAppId']
    resource = row['ResourceAppId']
    for app_id in (client, resource):
        if app_id is not None and not app_id_is_canonical(app_id):
            raise ValueError('Expected a canonical nonzero application GUID or null')
    observation = {'ObservedAt': timestamp, 'Activity': row['Activity'],
                   'ClientAppId': client, 'ResourceAppId': resource}
    if version == 1:
        observation['GrantedScopes'] = normalize_scopes(row['GrantedScopes'], minimum=1)
    else:
        grant_id = row['GrantId']
        if grant_id is not None and (not isinstance(grant_id, str) or not GRANT_ID.fullmatch(grant_id)):
            raise ValueError('Invalid grant identifier')
        before = normalize_scopes(row['ScopesBefore'], minimum=0)
        after = normalize_scopes(row['ScopesAfter'], minimum=0)
        observation.update(GrantId=grant_id, ScopesBefore=before, ScopesAfter=after,
                           AddedScopes=None, RemovedScopes=None)
        if before is not None and after is not None:
            observation['AddedScopes'] = sorted(set(after).difference(before))
            observation['RemovedScopes'] = sorted(set(before).difference(after))
    return result, observation


def replay(document):
    if (not isinstance(document, dict) or document.keys() != {'Format', 'SchemaVersion', 'Events'}
            or document['Format'] != FORMAT or type(document['SchemaVersion']) is not int
            or document['SchemaVersion'] not in (1, 2)):
        raise ValueError('Unsupported minimized grant audit input')
    rows = document['Events']
    if not isinstance(rows, list) or len(rows) > MAX_EVENTS:
        raise ValueError('Invalid or oversized audit event collection')

    version = document['SchemaVersion']
    activities = ACTIVITIES if version == 1 else (*ACTIVITIES, REMOVE)
    counts = {activity: Counter() for activity in activities}
    observations = []
    seen_v1 = set()
    for index, row in enumerate(rows, 1):
        try:
            result, observation = normalize_event(row, version, activities)
        except ValueError as exc:
            raise ValueError(f'Event {index}: {exc}') from None
        activity = row['Activity']
        if result != 'success':
            counts[activity]['UnknownResult' if result == 'unknown' else 'NotSuccessful'] += 1
        elif (observation['ClientAppId'] is None or observation['ResourceAppId'] is None
              or (version == 1 and observation['GrantedScopes'] is None)):
            counts[activity]['Unresolved'] += 1
        else:
            if version == 1:
                key = tuple(observation.values())
                if key in seen_v1:
                    counts[activity]['Duplicate'] += 1
                    continue
                seen_v1.add(key)
            counts[activity]['Resolved'] += 1
            observations.append(observation)

    if version == 1:
        observations.sort(key=lambda observation: tuple(observation.values()))
    else:
        observations.sort(key=lambda observation: json.dumps(list(observation.values())))

    return {
        'Format': 'TokenForgeGrantConsentAuditReplay',
        'SchemaVersion': version,
        'Evidence': 'OperatorReviewedTenantGrantAudit',
        'SourceWindowCoverage': 'Unknown',
        'CountsByActivity': {activity: dict(counts[activity]) for activity in activities},
        'Observations': observations,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, help='Private minimized JSON for one tenant')
    args = parser.parse_args()
    try:
        if not args.input.is_file():
            raise ValueError('Input must be a regular file')
        with args.input.open('rb') as source:
            raw = source.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError('Audit input exceeds 1 MiB')
        try:
            document = decode(raw.decode('utf-8'))
        except (ValueError, RecursionError):
            raise ValueError('Invalid audit input JSON') from None
        result = replay(document)
    except OSError:
        parser.exit(1, 'error: Unable to read audit input\n')
    except ValueError as exc:
        parser.exit(1, f'error: {exc}\n')
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
