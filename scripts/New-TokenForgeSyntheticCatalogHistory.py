#!/usr/bin/env python3
"""Create a deterministic, synthetic split catalog in a new local Git repository."""

import argparse
from hashlib import sha256
from importlib import import_module
import json
import os
from pathlib import Path
import subprocess

from tokenforge_catalog_candidate import compact_json
from tokenforge_offline_catalog import CATALOG_PATHS

ingest = import_module('Invoke-TokenForgePublicCatalogIngestion')
stage = import_module('Stage-TokenForgePublicCatalogUpdate')
ADDITION = '00000000-0000-4000-8000-000000000001'
REVIEWED = '00000000-0000-4000-8000-000000000002'
UNKNOWN = '00000000-0000-4000-8000-000000000003'
URLS = {name: f'https://raw.githubusercontent.com/{repo}/{branch}/{path}'
        for name, (repo, branch, path) in ingest.SOURCES.items()}


def digest(label):
    return sha256(label.encode()).hexdigest()


def discovery(when, names, resource):
    claims = [{'SourceName': 'ROADtoolsScopes', 'Location': URLS['roadtools'], 'Evidence': 'PublishedMetadata',
               'Name': names[0], 'IsResourceCandidate': resource[0]},
              {'SourceName': URLS['resources'], 'Location': URLS['resources'], 'Evidence': 'PublishedResource',
               'Name': names[1], 'IsResourceCandidate': resource[1]}]
    conflicts = [{'Field': 'Name', 'Values': sorted(names)}] if len(set(names)) > 1 else []
    attrs = {'AppId': REVIEWED, 'SourceClaims': claims, 'MetadataConflicts': conflicts, 'Name': names[0]}
    sources = [{'Name': c['SourceName'], 'Location': c['Location'], 'Evidence': c['Evidence']} for c in claims]
    return {'FirstSeenAt': when, 'LastSeenAt': when, 'Attributes': attrs, 'Sources': sources,
            'ContentSha256': sha256(compact_json({'Attributes': attrs, 'Sources': sources})).hexdigest()}


def generate(repo):
    repo.mkdir()
    # Keep local Git settings, templates, hooks and identity out of fixture bytes.
    env = {'PATH': os.environ['PATH'], 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
           'GIT_ALLOW_PROTOCOL': ''}
    for role in ('AUTHOR', 'COMMITTER'):
        env[f'GIT_{role}_NAME'] = 'Synthetic Fixture'
        env[f'GIT_{role}_EMAIL'] = 'fixture@example.invalid'

    def git(*args):
        return subprocess.check_output(['git', '-C', repo, *args], env=env, timeout=15,
                                       stderr=subprocess.DEVNULL, text=True).strip()

    git('init', '-q', '--initial-branch=synthetic', '--object-format=sha1', '--template=')
    documents = [{'Format': kind, 'SchemaVersion': version, 'Applications': {}}
                 for kind, version in stage.publisher.CATALOG_CONTRACTS]
    verified, excluded, evidence = (doc['Applications'] for doc in documents)
    commits = {}

    def commit(label, day):
        env['GIT_AUTHOR_DATE'] = env['GIT_COMMITTER_DATE'] = f'2026-01-{day}T12:00:00Z'
        for name, doc in zip(CATALOG_PATHS, documents):
            (repo / name).write_bytes(compact_json(doc) + b'\n')
        git('add', '--', *CATALOG_PATHS)
        git('commit', '-qm', 'Synthetic ' + label)
        commits[label] = git('rev-parse', 'HEAD')

    stamps = {name: {'source': name, 'url': url, 'revision': digest(name)[:40],
                     'sha256': digest(name + ' baseline'), 'currentIdCount': int(name != 'microsoftApps')}
              for name, url in URLS.items()}
    documents[1]['Upstream'] = list(stamps.values())
    url = URLS['microsoftApps']
    claim = {'Name': 'Synthetic Addition', 'SourceName': url, 'Location': url, 'Evidence': 'PublishedEntraDocs',
             'IsResourceCandidate': False}
    excluded[ADDITION] = ingest.candidate_row(ADDITION, [{
        'source': 'microsoftApps', 'url': url, 'currentClaims': [claim], 'checkedAt': '2026-01-02T00:00:00Z',
        'revision': digest('admission')[:40], 'captureSha256': digest('admission capture')}])
    excluded[UNKNOWN] = {'Disposition': 'Pending', 'CatalogRecord': {'AppId': UNKNOWN, 'Records': {
        'Discovery///': {'Kind': 'Discovery', 'Attributes': {'AppId': UNKNOWN, 'SourceClaims': []}}}}}

    old = discovery('2025-12-01T00:00:00Z', ['Synthetic West', 'Synthetic East'], [False, True])
    current = discovery('2026-01-03T00:00:00Z', ['Synthetic Central'] * 2, [True, True])
    current.update(Kind='Discovery', PreviousVersions=[old], CurrentVersionFirstSeenAt=current['FirstSeenAt'],
                   FirstSeenAt=old['FirstSeenAt'], PresentInLatestRun=True)
    verified[REVIEWED] = {'AppId': REVIEWED, 'FirstSeenAt': old['FirstSeenAt'], 'LastSeenAt': current['LastSeenAt'],
                          'Records': {'Discovery///': current}}
    reviewed = evidence[REVIEWED] = {'ObservedAtUtc': '2026-01-04', 'EvidenceSource': 'Synthetic lookup',
                                     'OwnerOutsideTargetTenant': False, 'SignInAudience': 'AzureADMyOrg',
                                     'SignInAudienceReview': {'ObservedOn': '2025-12-15'}}
    commit('legacy', '04')

    stage.preserve_additions(documents[1], [ADDITION])
    verified[ADDITION], evidence[ADDITION] = stage.promote(
        ADDITION, excluded.pop(ADDITION), {digest('synthetic review'): {
            'source': 'ServicePrincipalOwner', 'observedOn': '2026-01-05'}},
        stage.parse_time('2026-01-05T12:00:00Z'))
    reviewed.update(OwnerOutsideTargetTenant=True, SignInAudience='AzureADMultipleOrgs',
                    SignInAudienceReviewHistory=[{'Value': reviewed['SignInAudience'],
                                                  'Review': reviewed['SignInAudienceReview']}],
                    SignInAudienceReview={'ObservedOn': '2026-01-05'})
    commit('promoted', '05')

    # The full capture now includes the addition. Deliberately leave its old index behind.
    stamps['microsoftApps'].update(revision=digest('reconciled')[:40], sha256=digest('full capture'),
                                   currentIdCount=1, checkedAt='2026-01-06T00:00:00Z')
    reviewed.update(ObservedAtUtc='2026-01-06', OwnerOutsideTargetTenant=False)
    commit('staleBaseline', '06')
    return {'synthetic': True, 'commits': commits, 'promotedAppId': ADDITION}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='New repository directory')
    args = parser.parse_args()
    try:
        print(json.dumps(generate(args.output), sort_keys=True, indent=2))
    except (OSError, subprocess.SubprocessError):
        parser.exit(1, 'error: cannot create synthetic history in a new directory\n')


if __name__ == '__main__':
    main()
