"""Replay the 1,120 resource disagreements in the pinned three-snapshot report."""

from collections import Counter, defaultdict
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
REPORT = '91e1389c4aeb69037a230b7d80843a772acf4a98ba3104566f60df36e3c970bb'
EARLIER = {
    '2026-10-13': ('cf0307f', 'b32097761b8ab360fbca553375c51a670e77d3d43bc06a6dfe4e7e7d2d3cd980'),
    '2026-11-14': ('d7576fd', '639df4125260c10ce78983caa7f059baf425f4b5ccca96319850542f63047f31'),
}


def checked(data, digest):
    if sha256(data).hexdigest() != digest:
        raise ValueError('Use the exact December 27 report and pinned source captures')
    return json.loads(data)


def capture(name, digest):
    return checked(gzip.decompress((ROOT / (name + '.json.gz')).read_bytes()), digest)


def applications(rows):
    result = defaultdict(set)
    for row in rows:
        result[row['AppId'].lower().strip()].add('Published' + row['Source'])
    return result


def reconcile(report):
    sources = report['snapshots'][0]['sources']
    road = capture('roadtools', sources['roadtools']['sha256'])
    clients = {app.lower() for app in road['apps']}
    edges = {app.lower() for row in road['apps'].values() for app in row['scopes']}
    identifiers = {app.lower() for app in road['resourceidentifiers'].values()}
    resources = {row['resourceId'].lower() for row in capture('resources', sources['resources']['sha256'])}
    apps = {'2026-11-23': applications(capture('microsoftApps', sources['microsoftApps']['sha256']))}
    for day, (revision, digest) in EARLIER.items():
        apps[day] = applications(capture('microsoftApps-' + revision, digest))

    for event in report['disagreements']:
        if event['field'] != 'IsResourceCandidate':
            continue
        app, day = event['appId'], event['observedAt'][:10]
        signals = [key for key, ids in [('ScopeEdge', edges), ('Identifier', identifiers),
                                         ('ResourceList', resources)] if app in ids]
        expected = Counter()
        if app in clients:
            expected['roadtools', 'PublishedMetadata', 'RoleDefault'] += 1
        for evidence in apps[day][app]:
            expected['microsoftApps', evidence, 'RoleDefault'] += 1
        if app in edges or app in identifiers:
            expected['roadtools', 'PublishedResource', 'ResourceSignal'] += 1
        if app in resources:
            expected['resources', 'PublishedResource', 'ResourceSignal'] += 1

        # Compare each payload independently. Repetition is not corroboration.
        payloads = defaultdict(Counter)
        for variant in event['observations']:
            for origin in variant['origins']:
                for claim in origin['claims']:
                    payloads[origin['version']][origin['source'], claim['evidence'], claim['projection']] += 1
        commits = {version.split('/')[0] for version in payloads}
        if commits != {s['commit'] for s in report['snapshots']} or len(payloads) != len(commits):
            raise ValueError('Incomplete snapshots for ' + app)
        if not signals or any(actual != expected for actual in payloads.values()):
            raise ValueError('Unresolved projection for ' + app)
        yield {'appId': app, 'observedAt': event['observedAt'], 'signals': signals,
               'defaults': event['defaultRoles'], 'basis': 'HistoricalComparison' if day in EARLIER else 'Baseline'}


if __name__ == '__main__':
    rows = list(reconcile(checked(Path(sys.argv[1]).read_bytes(), REPORT)))
    print(json.dumps({'events': rows, 'byBasis': Counter(r['basis'] for r in rows),
                      'bySignals': Counter('+'.join(r['signals']) for r in rows)}, sort_keys=True, indent=2))
