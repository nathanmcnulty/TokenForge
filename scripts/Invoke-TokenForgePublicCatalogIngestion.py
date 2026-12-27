#!/usr/bin/env python3
"""Automatically admit bounded public EntraDocs additions as non-verified."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
from http.client import HTTPException
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import unicodedata
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

sys.dont_write_bytecode = True
from tokenforge_catalog_candidate import candidate_commit, compact_json
from tokenforge_offline_catalog import claim_ledger, decode


def load_tool(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


delta = load_tool('Diff-TokenForgePublicCatalog')
publisher = load_tool('Publish-TokenForgePublicCatalog')
SOURCES = {
    'roadtools': ('dirkjanm/ROADtools', 'master', 'roadtx/roadtools/roadtx/firstpartyscopes.json'),
    'microsoftApps': ('merill/microsoft-info', 'main', '_info/MicrosoftApps.json'),
    'resources': ('f-bader/entrascopes.com', 'main', 'resources.json'),
}
MAX_CAPTURE = 8 * 1024 * 1024
CLAIM_FIELDS = {'Evidence', 'Location', 'SourceName', 'Name', 'IsResourceCandidate'}
MAX_ADDITIONS = 25
UNSAFE_NAME = re.compile(r'[\x00-\x1f\x7f]|bearer\s|eyJ[A-Za-z0-9_-]{16}|'
                         r'-----BEGIN .*PRIVATE KEY|access_token|refresh_token|client_secret|ESTSAUTH|'
                         r'[?&](?:code|token|assertion|sig|key|password)=|[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}',
                         re.IGNORECASE)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def download(url, maximum):
    opener = build_opener(ProxyHandler({}), NoRedirect())
    request = Request(url, headers={'User-Agent': 'TokenForge-public-catalog'})
    with opener.open(request, timeout=15) as response:
        if response.status != 200:
            raise ValueError('Expected HTTP 200 for public source')
        length = response.headers.get('Content-Length')
        raw = response.read(maximum + 1)
        if length is not None and (not re.fullmatch(r'[0-9]+', length) or int(length) != len(raw)):
            raise ValueError('Public source response length mismatch')
    if len(raw) > maximum:
        raise ValueError('Public source response exceeds its byte limit')
    return raw


def collect(stamps, captures, checked_at):
    observations = {}
    receipt = captures.parent / 'observations.json'
    for name, (repo, branch, path) in SOURCES.items():
        url = f'https://raw.githubusercontent.com/{repo}/{branch}/{path}'
        if stamps[name]['url'] != url:
            raise ValueError('Catalog baseline disagrees with a configured public source')
        query = urlencode({'sha': branch, 'path': path, 'per_page': 1})
        observation = {'checkedAt': checked_at}
        raw = None
        try:
            rows = decode(download(f'https://api.github.com/repos/{repo}/commits?{query}', 128 * 1024))
            if (not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict)
                    or not delta.hex_id(rows[0].get('sha'), 40)):
                raise ValueError('Public source did not return an exact file revision')
            revision = observation['revision'] = rows[0]['sha']
            if revision != stamps[name]['revision'] or stamps[name].get('additions'):
                raw = download(f'https://raw.githubusercontent.com/{repo}/{revision}/{path}', MAX_CAPTURE)
        except (OSError, HTTPException, ValueError):
            observation['status'] = 'Unavailable'
        if raw is not None:
            (captures / (name + '.json')).write_bytes(raw)
            observation['sha256'] = hashlib.sha256(raw).hexdigest()
        observations[name] = observation
        # Keep the last complete checkpoint readable if a later request is interrupted.
        temporary = receipt.with_suffix('.tmp')
        write_json(temporary, observations)
        temporary.replace(receipt)
    return observations


def candidate_row(app_id, evidence):
    if len(evidence) != 1:
        return None
    source = evidence[0]
    repo, branch, path = SOURCES['microsoftApps']
    official_url = f'https://raw.githubusercontent.com/{repo}/{branch}/{path}'
    claims = source['currentClaims']
    if source['source'] != 'microsoftApps' or source['url'] != official_url or len(claims) != 1:
        return None
    claim = claims[0]
    if (claim.keys() != CLAIM_FIELDS or claim['Evidence'] != 'PublishedEntraDocs'
            or claim['Location'] != official_url or claim['SourceName'] != official_url
            or type(claim['IsResourceCandidate']) is not bool):
        return None
    name = claim['Name']
    if (not isinstance(name, str) or len(name) > 256 or UNSAFE_NAME.search(name)
            or any(unicodedata.category(c) in {'Cc', 'Cf', 'Cs', 'Zl', 'Zp'}
                   or c in '\u034f\u115f\u1160\u2800\u3164\uffa0' for c in name)
            or not any(unicodedata.category(c)[0] in 'LNPS' for c in name)):
        return None
    when = source['checkedAt']
    origins = [{'Name': claim['SourceName'], 'Location': claim['Location'], 'Evidence': claim['Evidence']}]
    attrs = {'AppId': app_id, 'Name': name, 'Ownership': 'Unverified',
             'IsResourceCandidate': claim['IsResourceCandidate'], 'SourceClaims': claims, 'MetadataConflicts': []}
    discovery = {'Kind': 'Discovery', 'FirstSeenAt': when, 'LastSeenAt': when,
                 'CurrentVersionFirstSeenAt': when, 'PresentInLatestRun': True,
                 'Attributes': attrs, 'Sources': origins, 'PreviousVersions': [],
                 'ContentSha256': hashlib.sha256(compact_json({'Attributes': attrs, 'Sources': origins})).hexdigest()}
    return {'Disposition': 'Pending', 'Reason': 'Public EntraDocs discovery; ownership unverified',
            'CatalogRecord': {'AppId': app_id, 'FirstSeenAt': when, 'LastSeenAt': when,
                              'Records': {'Discovery///': discovery}},
            'Evidence': {'EvidenceSource': 'PublishedEntraDocs', 'ObservedAtUtc': when, 'Result': 'Pending',
                         'PublicSourceRevision': source['revision'], 'PublicCaptureSha256': source['captureSha256']}}


def apply_policy(documents, result, evidence):
    if not result['complete']:
        raise ValueError('Public source comparison is incomplete')
    verified, excluded = (doc['Applications'] for doc in documents[:2])
    eligible = {}
    deferred = {}
    for app_id, sources in sorted(evidence.items()):
        if app_id in verified or app_id in excluded:
            deferred[app_id] = 'ExistingRecord'
        elif (row := candidate_row(app_id, sources)) is None:
            deferred[app_id] = 'OutsideAdmissionPolicy'
        else:
            eligible[app_id] = row
    if len(eligible) > MAX_ADDITIONS:
        return {}, deferred | dict.fromkeys(eligible, 'BatchLimitExceeded')
    return eligible, deferred


def write_json(path, value):
    with path.open('xb') as output:
        output.write(publisher.canonical_json(value))
        output.flush()
        os.fsync(output.fileno())


def run(args):
    if args.publish and args.observations is not None:
        raise ValueError('Publication requires captures acquired directly from the configured sources')
    if args.publish and args.baseline_commit is not None:
        raise ValueError('Publication selects the current remote catalog parent')
    if (args.observations is None) != (args.captures is None):
        raise ValueError('Supply both observations and captures for an offline replay')
    if args.observations is not None and args.baseline_commit is None:
        raise ValueError('Offline replay requires an exact baseline commit')
    parent = args.baseline_commit
    if parent is None:
        parent = publisher.remote_tip(args.repo)
        subprocess.run([*publisher.publication_git(args.repo), 'fetch', '--quiet', '--no-tags',
                        '--no-write-fetch-head', publisher.DATA_URL, parent], check=True, timeout=60,
                       env={**os.environ, 'GIT_TERMINAL_PROMPT': '0'})
    base = publisher.PublicCatalogReview(args.repo, parent)
    documents, _ = base.snapshot()
    verified, excluded = (doc['Applications'] for doc in documents[:2])
    captures = args.output / 'captures'
    args.output.mkdir(mode=0o700)
    captures.mkdir(mode=0o700)
    stamps = delta.pinned_sources(documents[1])
    if args.observations is None:
        checked_at = datetime.now(timezone.utc).isoformat(timespec='seconds')
        observations = collect(stamps, captures, checked_at)
    else:
        with args.observations.open('rb') as stream:
            raw = stream.read(16385)
        if len(raw) > 16384:
            raise ValueError('Observation document exceeds 16 KiB')
        observations = decode(raw)
        write_json(args.output / 'observations.json', observations)

    def project(name, pin):
        capture = captures / (name + '.json')
        if args.captures is not None:
            with (args.captures / capture.name).open('rb') as stream:
                raw = stream.read(MAX_CAPTURE + 1)
            if len(raw) > MAX_CAPTURE or hashlib.sha256(raw).hexdigest() != pin:
                raise ValueError('Offline capture size or digest is invalid')
            capture.write_bytes(raw)
        command = ['pwsh', '-NoProfile', '-NonInteractive', '-File',
                   str(Path(__file__).with_name('Read-TokenForgeCatalogSourceClaims.ps1')),
                   '-Name', name, '-CapturePath', str(capture), '-Sha256', pin,
                   '-NativeExecutablePath', str(args.native)]
        return decode(subprocess.check_output(command, stderr=subprocess.PIPE, timeout=180))

    evidence = {}
    result = delta.compare(documents[1], observations, lambda: claim_ledger(verified, excluded), project, evidence)
    write_json(args.output / 'comparison.json', result)
    if not result['complete']:
        report = {'policyVersion': 1, 'parent': parent, 'status': 'Incomplete',
                  'stagedAppIds': [], 'coverageGaps': result['coverageGaps']}
        write_json(args.output / 'result.json', report)
        return report
    accepted, deferred = apply_policy(documents, result, evidence)
    write_json(args.output / 'deferred.json', {app_id: {'reason': reason, 'evidence': evidence[app_id]}
                                               for app_id, reason in deferred.items()})
    report = {'policyVersion': 1, 'parent': parent, 'stagedAppIds': sorted(accepted),
              'deferredCount': len(deferred), 'status': 'NoChange'}
    if 'BatchLimitExceeded' in deferred.values():
        report.update(status='BatchLimitExceeded', batchLimit=MAX_ADDITIONS)
    if not accepted:
        write_json(args.output / 'result.json', report)
        return report

    excluded.update(accepted)
    non_verified = documents[1]
    additions = dict(stamps['microsoftApps']['additions'])
    for app_id in accepted:
        pin, = evidence[app_id]
        additions[app_id] = {'baseSha256': pin['previousCaptureSha256'], 'revision': pin['revision'],
                             'sha256': pin['captureSha256'],
                             'claimsSha256': delta.claims_digest(delta.claims_for(pin['currentClaims'], pin['url']))}
    before = non_verified.get('PublicAdditions')
    non_verified['PublicAdditions'] = additions
    if 'Summary' in non_verified:
        non_verified['Summary'].update(Counter(row['Disposition'] for row in excluded.values()))
        non_verified['Summary'].update(totalIds=len(verified) + len(excluded), verifiedIds=len(verified))
    when = max(datetime.fromisoformat(row['Evidence']['ObservedAtUtc'].replace('Z', '+00:00'))
               for row in accepted.values())
    if 'UpdatedAt' in non_verified:
        when = max(when, datetime.fromisoformat(non_verified['UpdatedAt'].replace('Z', '+00:00')))
        non_verified['UpdatedAt'] = when.isoformat()
    candidate = candidate_commit(base, documents, {1}, when, 'Admit policy-eligible public catalog discoveries')
    review = decode(publisher.review(args.repo, parent, candidate))
    changes = review['changes']
    metadata = changes.get('applications.non-verified.json', {}).get('metadata', {})
    if (set(changes) != {'applications.non-verified.json'}
            or metadata.get('PublicAdditions') != {'before': before, 'after': additions,
                                                    'added': before is None, 'removed': False}
            or changes['applications.non-verified.json']['applications'] !=
            {app_id: {'before': None, 'after': row, 'added': True, 'removed': False}
             for app_id, row in accepted.items()}
            or set(metadata) - {'Summary', 'UpdatedAt', 'PublicAdditions'}):
        raise ValueError('Candidate exceeds the additive publication policy')
    review_pin = hashlib.sha256(publisher.canonical_json(review)).hexdigest()

    def prepare(decision):
        write_json(args.output / 'review.json', review)
        report.update(candidate=candidate, reviewSha256=review_pin, status='CandidatePrepared', quality=decision)
        write_json(args.output / 'candidate.json', report)

    if args.publish:
        report.update(publisher.publish(args.repo, parent, candidate, review_pin, before_push=prepare))
    else:
        prepare(publisher.publication_quality(args.repo, review))
    write_json(args.output / 'result.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', default='.')
    parser.add_argument('--native', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--baseline-commit')
    parser.add_argument('--observations', type=Path)
    parser.add_argument('--captures', type=Path)
    parser.add_argument('--publish', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    if any(name.startswith('GIT_') and name != 'GIT_PAGER' for name in os.environ):
        parser.exit(1, 'Run ingestion without inherited GIT_ overrides\n')
    try:
        report = run(args)
        print(json.dumps(report, sort_keys=True))
        if report['status'] == 'Incomplete':
            sys.exit(2)
    except publisher.QualityRefused as error:
        parser.exit(1, f'{error}\n')
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'Public catalog ingestion stopped ({type(exc).__name__}); inspect private receipts\n')


if __name__ == '__main__':
    main()
