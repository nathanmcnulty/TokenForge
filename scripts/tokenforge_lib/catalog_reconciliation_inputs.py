"""Frozen input and capture-date binding for public catalog reconciliation."""

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key: ' + key)
        result[key] = value
    return result


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def encoded(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2) + '\n').encode()


def regular(path):
    if not path.is_file() or any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('Expected an unlinked regular file: ' + str(path))
    return path


def select_permission_overlap(baseline, content_sha256):
    matches = []
    for path in sorted((baseline / 'identifier-overlaps').glob('*.json')):
        report = read(regular(path))
        catalog = report.get('Catalog') if isinstance(report, dict) else None
        if isinstance(catalog, dict) and catalog.get('ContentSha256') == content_sha256:
            matches.append((path, report))
    if not matches:
        raise ValueError('No identifier-overlaps report matches the pinned baseline manifest ContentSha256 ' +
                         str(content_sha256) + '.')
    if len(matches) != 1:
        names = ', '.join(path.name for path, _ in matches)
        raise ValueError(str(len(matches)) + ' identifier-overlaps reports match the pinned baseline manifest ' +
                         'ContentSha256 ' + str(content_sha256) + ': ' + names)
    return matches[0]


def timestamp(value):
    result = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if result.utcoffset() != timedelta(0):
        raise ValueError('Observation timestamp must be UTC.')
    return result


def capture_observation(incoming, health, acquisition):
    if acquisition['kind'] not in {'FrozenAnonymousPublicInputs', 'FrozenSyntheticFixtureInputs'} or acquisition['schemaVersion'] != 1 or acquisition['authentication'] is not False:
        raise ValueError('Unexpected frozen acquisition envelope.')
    start, finish = timestamp(acquisition['startedAt']), timestamp(acquisition['finishedAt'])
    projection = timestamp(health['collectedAt'])
    if not start <= finish <= projection <= datetime.now(timezone.utc) + timedelta(minutes=5):
        raise ValueError('Projection date is not bound to the original capture window.')
    expected_requests = 0 if acquisition['kind'] == 'FrozenSyntheticFixtureInputs' else sum(s['attempts'] for s in acquisition['sources'])
    if acquisition['requests'] != expected_requests or not 0 <= acquisition['requests'] <= 6:
        raise ValueError('Acquisition accounting mismatch.')
    if len(acquisition['sources']) != 3 or len({s['name'] for s in acquisition['sources']}) != 3:
        raise ValueError('Acquisition membership mismatch.')
    for source in acquisition['sources']:
        if source['status'] == 'Captured' and not start <= timestamp(source['retrievedAt']) <= finish:
            raise ValueError('Retrieval date differs from capture window.')
        if not 1 <= source['attempts'] <= 2 or not 0 <= source['bytes'] <= 8388608:
            raise ValueError('Acquisition source bound.')
    if acquisition['complete'] != all(s['status'] == 'Captured' for s in acquisition['sources']):
        raise ValueError('Acquisition completeness mismatch.')
    result = copy.deepcopy(incoming)
    if health['complete'] and health['candidateCount']:
        origin = result['Origins']['Discovery///']
        latest = [r for r in result['Runs'] if r['Id'] == origin['LastRunId']]
        if len(latest) != 1 or timestamp(latest[0]['ObservedAt']) != projection:
            raise ValueError('Missing latest observation binding.')
        stamp = acquisition['finishedAt']
        origin['LastObservedAt'] = stamp
        latest[0]['ObservedAt'] = stamp
        # Only new projection observations move to their actual capture date.
        # Frozen raw exchange and all older history/RecordedAt values stay intact.
        for app in result['Applications'].values():
            for payload in (app, app['Records']['Discovery///']):
                for key in ('FirstSeenAt', 'LastSeenAt', 'CurrentVersionFirstSeenAt'):
                    if key in payload and timestamp(payload[key]) == projection:
                        payload[key] = stamp
        if timestamp(result['CreatedAt']) > finish:
            result['CreatedAt'] = stamp
    return result
