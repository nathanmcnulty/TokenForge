"""Review and publish one exact commit of the public split catalog."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
import re
import subprocess
import sys

from tokenforge_lib.catalog_quality import CATALOG_FILES, PublicCatalogReview, expand_as_of
from tokenforge_lib.json_io import load_script, sha256_bytes
from tokenforge_offline_catalog import OfflineCatalog


DATA_URL = 'https://github.com/nathanmcnulty/TokenForge.git'
DATA_REF = 'refs/heads/discovery-data'
QUALITY_MAX_AGE_DAYS = 30


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                       allow_nan=False) + '\n').encode()


def changes(before, after):
    return {key: {'before': before.get(key), 'after': after.get(key),
                  'added': key not in before, 'removed': key not in after}
            for key in sorted(before.keys() | after.keys())
            if key not in before or key not in after
            or canonical_json(before[key]) != canonical_json(after[key])}


def review(repo, parent, candidate):
    base = PublicCatalogReview(repo, parent)
    proposal = PublicCatalogReview(repo, candidate)
    raw_commit = proposal._read('cat-file', 'commit', candidate)
    headers = raw_commit.split(b'\n\n', 1)[0].splitlines()
    if [header for header in headers if header.startswith(b'parent ')] != [b'parent ' + parent.encode()]:
        raise ValueError('Candidate must be one commit directly on the expected parent')
    catalog_paths = {name.encode() for name in CATALOG_FILES}
    other_entries = []
    for snapshot in (base, proposal):
        tree = snapshot._read('ls-tree', '-z', snapshot.commit).split(b'\0')[:-1]
        other_entries.append([entry for entry in tree if entry.split(b'\t', 1)[1] not in catalog_paths])
    if other_entries[0] != other_entries[1]:
        raise ValueError('Candidate must change only the public catalog files')
    previous, _ = base.snapshot()
    proposed, hashes = proposal.snapshot()
    files = {}
    for name, before, after in zip(CATALOG_FILES, previous, proposed):
        before_apps = before.pop('Applications')
        after_apps = after.pop('Applications')
        metadata = changes(before, after)
        applications = changes(before_apps, after_apps)
        if metadata or applications:
            files[name] = {'metadata': metadata, 'applications': applications}
    if not any(file['applications'] or file['metadata'].keys() - {'CreatedAt', 'UpdatedAt'}
               for file in files.values()):
        raise ValueError('Candidate has no semantic catalog changes')
    return canonical_json({
        'schemaVersion': 1,
        'destination': DATA_URL,
        'ref': DATA_REF,
        'expectedParent': parent,
        'candidate': candidate,
        'commitObject': raw_commit.decode('utf-8'),
        'sha256': hashes,
        'changes': files,
    })


def publication_git(repo):
    git = ['git', '--no-replace-objects', '-C', repo,
           '-c', f'http.{DATA_URL}.followRedirects=false']
    rules = subprocess.run(
        [*git, 'config', '--null', '--get-regexp', r'^(url\..*\.(insteadof|pushinsteadof)|remote\..*)$'],
        capture_output=True, timeout=30)
    if rules.returncode != 1:
        rules.check_returncode()
    url = DATA_URL.encode()
    for rule in rules.stdout.split(b'\0')[:-1]:
        key, _, prefix = rule.partition(b'\n')
        section, _, setting = key.partition(b'.')
        subsection = setting.rpartition(b'.')[0]
        if ((section == b'remote' and subsection == url)
                or (section == b'url' and url.startswith(prefix) and subsection != prefix)):
            raise ValueError('Git rewrites the reviewed publication destination')
    effective = subprocess.check_output([*git, 'ls-remote', '--get-url', DATA_URL], timeout=30, text=True)
    if effective != DATA_URL + '\n':
        raise ValueError('Git rewrites the reviewed publication destination')
    return git


def remote_tip(repo):
    git = publication_git(repo)
    output = subprocess.check_output(
        [*git, 'ls-remote', '--exit-code', '--refs', DATA_URL, DATA_REF],
        env={**os.environ, 'GIT_TERMINAL_PROMPT': '0', 'GIT_NO_LAZY_FETCH': '1'}, timeout=30, text=True)
    match = re.fullmatch(r'([0-9a-f]{40})\t' + re.escape(DATA_REF) + '\n', output)
    if not match:
        raise ValueError('Could not identify the exact publication ref')
    return match[1]


def fetch_tip(repo, tip):
    subprocess.run([*publication_git(repo), 'fetch', '--quiet', '--no-tags', '--no-write-fetch-head',
                    DATA_URL, tip], check=True, capture_output=True, timeout=60,
                   env={**os.environ, 'GIT_TERMINAL_PROMPT': '0', 'GIT_NO_LAZY_FETCH': '1'})


def publication_observation(repo, candidate, tip, *, fetched=False):
    """Confirm only the exact reviewed object or a tip that contains it."""
    if tip == candidate:
        return {'status': 'AlreadyPublished', 'commit': candidate}
    if not fetched:
        fetch_tip(repo, tip)
    catalog = OfflineCatalog(repo, tip)
    check = subprocess.run([*catalog.git, 'merge-base', '--is-ancestor', candidate, tip],
                           env=catalog.environment, capture_output=True, timeout=30)
    if check.returncode == 1:
        return None
    check.check_returncode()
    return {'status': 'PublishedThenAdvanced', 'commit': candidate, 'tip': tip}


class QualityRefused(ValueError):
    """Safe to display without exposing evidence or local paths."""


def publication_quality(repo, receipt):
    """Apply the regression-only policy to an independently generated review."""
    gate = load_script('Test-TokenForgeCatalogQuality')
    parent, candidate = receipt['expectedParent'], receipt['candidate']
    try:
        commit = OfflineCatalog(repo, candidate)
        seconds = int(commit._read('show', '-s', '--format=%ct', candidate))
        day = datetime.fromtimestamp(seconds, timezone.utc).date().isoformat()
        report = gate.evaluate(repo, parent, candidate, day, QUALITY_MAX_AGE_DAYS)
        before, after = report['snapshots']
        findings = report['findings']
        if ((before['commit'], after['commit']) != (parent, candidate)
                or after['sha256'] != receipt['sha256']
                or not isinstance(findings, list) or any(type(f['inherited']) is not bool for f in findings)):
            raise ValueError('Unexpected quality report')
        blocking = Counter(f['code'] for f in findings if not f['inherited'])
        unresolved = Counter(f['code'] for f in findings if f['inherited'])
        expected = {'format': 'TokenForgeCatalogQuality', 'schemaVersion': 1,
                    'baseline': parent, 'candidate': candidate, 'asOf': expand_as_of(day),
                    'maxAgeDays': QUALITY_MAX_AGE_DAYS, 'exceptionsSha256': None, 'reviewed': [],
                    'passed': not findings, 'noNewBlockers': not blocking,
                    'blocking': blocking, 'needsReview': unresolved}
        # Compare JSON types too. In Python, True == 1 and False == 0.
        if (canonical_json({k: report[k] for k in expected}) != canonical_json(expected)
                or unresolved.keys() - {'MissingDate', 'MissingProvenance', 'Contradiction'}):
            raise ValueError('Inconsistent quality decision')
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, OSError,
            RecursionError, subprocess.SubprocessError) as error:
        raise QualityRefused('Invalid catalog quality input or report') from error
    decision = {'policy': 'RegressionOnlyV1', 'asOf': report['asOf'], 'maxAgeDays': QUALITY_MAX_AGE_DAYS,
                'blocking': blocking, 'unresolvedInherited': unresolved}
    if blocking:
        raise QualityRefused('Catalog quality refused ' + json.dumps(decision, sort_keys=True))
    return decision


def publish(repo, parent, candidate, approved_sha256, *, before_push=None):
    receipt = review(repo, parent, candidate)
    digest = sha256_bytes(receipt)
    if digest != approved_sha256:
        raise ValueError('Approval digest does not match the exact catalog review')
    tip = remote_tip(repo)
    if tip != parent:
        observed = publication_observation(repo, candidate, tip)
        if observed:
            return observed
        raise ValueError(f'Publication parent changed to {tip}; review a new candidate')
    decision = publication_quality(repo, json.loads(receipt))
    git = publication_git(repo)
    if before_push is not None:
        before_push(decision)
    else:
        print(json.dumps(decision, sort_keys=True), file=sys.stderr)
    try:
        subprocess.run(
            [*git, 'push', '--no-follow-tags', '--recurse-submodules=no',
             f'--force-with-lease={DATA_REF}:{parent}', DATA_URL, f'{candidate}:{DATA_REF}'],
            env={**os.environ, 'GIT_TERMINAL_PROMPT': '0', 'GIT_NO_LAZY_FETCH': '1'}, check=True, timeout=60, stdout=sys.stderr)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        # A failed acknowledgement can still leave the reviewed commit published.
        pass
    tip = remote_tip(repo)
    if tip == candidate:
        return {'status': 'Published', 'commit': candidate}
    if tip != parent:
        observed = publication_observation(repo, candidate, tip)
        if observed:
            return observed
    raise ValueError(f'Publication not confirmed; observed {DATA_REF} at {tip}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', default='.')
    parser.add_argument('--expected-parent', required=True)
    parser.add_argument('--candidate', required=True)
    parser.add_argument('--approved-review-sha256', help='Publish using the exact independently reviewed digest')
    args = parser.parse_args()
    try:
        if args.approved_review_sha256 is None:
            sys.stdout.buffer.write(review(args.repo, args.expected_parent, args.candidate))
        else:
            result = publish(args.repo, args.expected_parent, args.candidate, args.approved_review_sha256)
            sys.stdout.buffer.write(canonical_json(result))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'{exc}\n')


if __name__ == '__main__':
    main()
