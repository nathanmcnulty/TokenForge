"""Publish unambiguous, exact Microsoft-owner readbacks to TokenForge's data branch."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import fcntl
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True


def load_tool(filename):
    spec = importlib.util.spec_from_file_location(filename, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lab = load_tool('Invoke-TokenForgeLabAppIdReview.py')
staging = load_tool('Stage-TokenForgePublicCatalogUpdate.py')
publisher, reviewer = staging.publisher, staging.reviewer
RUN_NAME = re.compile(r'[0-9]{8}T[0-9]{6}Z-[A-Za-z0-9_-]+')
CONTRARY_OUTCOMES = {'OwnerOutsideRegistry', 'ManagedIdentity', 'OtherPrincipalType'}


def read_private(path):
    lab.private_path(path)
    raw, digest = reviewer.read_bytes(path)
    return lab.decode(raw), digest


def collect_evidence(state, config, base, current, now):
    positive, contrary, sources, timestamps = {}, set(), {}, {}
    checked_catalogs = {base.commit}
    for run in sorted(state.iterdir()):
        if not RUN_NAME.fullmatch(run.name):
            continue
        lab.private_path(run, directory=True)
        if not all((run / name).is_file() for name in ('readback.json', 'reviewed-draft.json', 'issue.json')):
            continue  # A process can be interrupted before its receipt is complete.
        receipt, digest = read_private(run / 'readback.json')
        if (set(receipt) != {'checkedAt', 'catalogCommit', 'issue', 'rows', 'failure'}
                or receipt['issue'] != lab.ISSUE
                or not re.fullmatch(r'[0-9a-f]{40}', receipt['catalogCommit'])):
            raise ValueError('Invalid worker receipt')
        failure = receipt['failure']
        if failure is not None and failure not in ('LookupFailed', 'RegistrationUncertain'):
            raise ValueError('Unexpected readback completion status')
        checked = datetime.fromisoformat(receipt['checkedAt'])
        if checked.utcoffset() != timezone.utc.utcoffset(None) or checked > now:
            raise ValueError('Invalid worker receipt time')
        ids = [row['appId'] for row in receipt['rows']]
        rows = lab.validate_rows({'rows': receipt['rows'], 'failure': None}, ids)
        maximum = 9 if failure else 10
        if (len(ids) > maximum or (not ids and not failure)
                or len(set(ids)) != len(ids) or not all(map(lab.app_id_is_canonical, ids))):
            raise ValueError('Invalid completed readback cohort')
        snapshot, _ = read_private(run / 'issue.json')
        historical, updated, _ = reviewer.read_snapshot(snapshot, lab.ISSUE)
        if (snapshot['issue'].get('node_id') != config['issueNodeId']
                or updated.replace(tzinfo=timezone.utc) > checked or not set(ids) <= historical.keys()):
            raise ValueError('Readback does not match its queued candidates')
        draft, _ = read_private(run / 'reviewed-draft.json')
        expected = {'format': 'TokenForgeReviewedAppIdEvidence', 'schemaVersion': 1,
                    'issue': lab.ISSUE, 'issuer': config['issuer'],
                    'records': lab.draft_records(rows, digest, checked.date().isoformat())}
        if draft != expected:
            raise ValueError('Worker draft disagrees with its exact readback')
        if receipt['catalogCommit'] not in checked_catalogs:
            base._read('merge-base', '--is-ancestor', receipt['catalogCommit'], base.commit)
            checked_catalogs.add(receipt['catalogCommit'])
        contrary.update(row['appId'] for row in rows if row['outcome'] in CONTRARY_OUTCOMES)
        for binding in expected['records']:
            app = binding['appId']
            if app in current and binding['outcome'] in ('MicrosoftOwner', 'Audience'):
                positive.setdefault(app, []).append(binding)
                sources[digest] = run.name
                timestamps[digest] = checked
    eligible = {}
    for app, records in positive.items():
        audiences = {record['audience'] for record in records if record['outcome'] == 'Audience'}
        if app in contrary or len(audiences) > 1 or not any(record['outcome'] == 'MicrosoftOwner' for record in records):
            continue
        eligible[app] = records
    return eligible, sources, timestamps


def assert_public_diff(receipt, apps, expected):
    files = receipt['changes']
    if set(files) - set(publisher.CATALOG_FILES):
        raise ValueError('Unexpected automatic publication file')
    for index, name in enumerate(publisher.CATALOG_FILES):
        change = files.get(name, {'applications': {}, 'metadata': {}})
        if set(change['applications']) != (set(apps) if index != 1 else expected):
            raise ValueError('Automatic publication AppIDs differ from authorized candidates')
        allowed_metadata = {'UpdatedAt', 'Summary'} if index == 1 else {'UpdatedAt'}
        if set(change['metadata']) - allowed_metadata:
            raise ValueError('Unexpected automatic publication metadata')
        for application in change['applications'].values():
            if (index == 1 and (not application['removed'] or application['added'])
                    or index != 1 and (not application['added'] or application['removed'])):
                raise ValueError('Automatic publication may only promote new verified entries')


def upstream_review(nonverified, app_ids, candidate):
    """Record source gaps without granting a scheduler permission to create a third-party PR."""
    reviews = []
    for upstream in nonverified.get('Upstream', []):
        url = upstream['url']
        match = re.fullmatch(r'https://raw\.githubusercontent\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/[^?#]+', url)
        if not match:
            continue
        missing = []
        for app in app_ids:
            record = nonverified['Applications'].get(app, {}).get('CatalogRecord', {})
            attrs = record.get('Records', {}).get('Discovery///', {}).get('Attributes', {})
            if not any(claim.get('Location') == url for claim in attrs.get('SourceClaims', [])):
                missing.append(app)
        if missing:
            reviews.append({'repository': match[1], 'sourceRevision': upstream['revision'], 'appIds': missing,
                            'requiresApprovalToOpenPr': match[1].split('/', 1)[0].casefold() != 'nathanmcnulty'})
    return {'catalogCandidate': candidate, 'basis': 'published-source-snapshot',
            'requiresCurrentSourceAndFieldVerification': True, 'sources': reviews}


def publish_ready(args):
    config = lab.load_config(args.config)
    state = lab.private_path(args.state, directory=True)
    journal = lab.private_path(args.journal, directory=True)
    lock = os.open(state / '.worker.lock', os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    with os.fdopen(lock, 'r+b') as slot:
        if not stat.S_ISREG(os.fstat(slot.fileno()).st_mode):
            raise ValueError('Invalid worker lock')
        fcntl.flock(slot, fcntl.LOCK_EX | fcntl.LOCK_NB)
        parent = publisher.remote_tip(args.repo)
        subprocess.run([*publisher.publication_git(args.repo), 'fetch', '--quiet', '--no-tags',
                        '--no-write-fetch-head', publisher.DATA_URL, parent], check=True,
                       timeout=60, capture_output=True)
        base = publisher.PublicCatalogReview(args.repo, parent)
        documents, _ = base.snapshot()
        verified, excluded, ledger = [doc['Applications'] for doc in documents]
        snapshot = lab.read_queue(config['issueNodeId'])
        queue, _, _ = reviewer.read_snapshot(snapshot, lab.ISSUE)
        eligible, sources, timestamps = collect_evidence(
            state, config, base, queue.keys() - verified.keys(), datetime.now(timezone.utc))
        # Preserve contradictory catalog dispositions until later evidence resolves them.
        for app in list(eligible.keys() & excluded.keys()):
            observation = excluded[app].get('Evidence') or {}
            if (excluded[app].get('Disposition') not in ('Pending', 'CouldntAdd')
                    or observation.get('Result') in ('NonMicrosoftOwner', 'ManagedIdentity')
                    or observation.get('SignInAudience') not in (
                        {None} | {record.get('audience') for record in eligible[app]})):
                eligible.pop(app)
        if not eligible:
            return {'status': 'NoWork', 'catalogCommit': parent}
        app_ids = sorted(eligible)
        records = [record for app in app_ids for record in eligible[app]]
        records = list({record['receiptId']: record for record in records}.values())
        unsigned = {'format': 'TokenForgeReviewedAppIdEvidence', 'schemaVersion': 1,
                    'issue': lab.ISSUE, 'issuer': config['issuer'], 'records': records}
        reviewed = reviewer.read_reviewed(unsigned, lab.ISSUE)
        work = Path(tempfile.mkdtemp(prefix='review-', dir=journal))
        key = lab.private_path(args.signing_key)
        signers = lab.private_path(args.allowed_signers)
        evidence_path = work / 'reviewed.json'
        lab.write_json(evidence_path, unsigned)
        subprocess.run(['ssh-keygen', '-Y', 'sign', '-f', str(key), '-n',
                        'tokenforge-appid-review', str(evidence_path)], check=True, timeout=15,
                       stdin=subprocess.DEVNULL, capture_output=True)
        signed_bytes = evidence_path.read_bytes()
        if signed_bytes != publisher.canonical_json(unsigned):
            raise ValueError('Publication evidence changed before signing')
        reviewer.verify_signature(signed_bytes, evidence_path.with_suffix('.json.sig').read_bytes(),
                                  config['issuer'], signers)

        source_pins = {row['receiptSha256'] for row in records}
        when = max([datetime.fromtimestamp(int(base._read('show', '-s', '--format=%ct', parent)), timezone.utc)]
                   + [timestamps[digest] for digest in source_pins])
        counts = Counter(row['Disposition'] for row in excluded.values())
        was_excluded = set(app_ids) & excluded.keys()
        proposal_inputs = {'Upstream': documents[1].get('Upstream', []),
                           'Applications': {app: excluded[app] for app in was_excluded}}
        changed = set()
        for app in app_ids:
            case = {'reviewState': 'MicrosoftOwner',
                    'activeEvidenceIds': [wid for wid, row in reviewed.items() if row['appId'] == app]}
            updates, _ = staging.apply_case(app, case, reviewed, verified, excluded, ledger, when)
            if not updates:
                raise ValueError('Qualified candidate did not produce a promotion')
            changed.update(updates)
        candidate = staging.finish_candidate(base, documents, changed, counts, when, 'Publish verified Paseo catalog findings')
        diff = publisher.review(args.repo, parent, candidate)
        assert_public_diff(lab.decode(diff), app_ids, was_excluded)
        (work / 'catalog-review.json').write_bytes(diff)
        approval = hashlib.sha256(diff).hexdigest()
        lab.write_json(work / 'authorization.json', {'policy': 'PaseoMicrosoftOwnerV1',
                       'candidate': candidate, 'expectedParent': parent, 'reviewSha256': approval,
                       'sourceRuns': {digest: sources[digest] for digest in sorted(source_pins)}})
        proposals = upstream_review(proposal_inputs, app_ids, candidate)
        if proposals['sources']:
            lab.write_json(work / 'upstream-review.json', proposals)
        result = {'status': 'Ready', 'commit': candidate}
        if args.publish:
            result = publisher.publish(args.repo, parent, candidate, approval)
        result.update(promotions=len(app_ids), receipt=work.name, upstreamSources=len(proposals['sources']))
        lab.write_json(work / 'result.json', result)
        return result


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('repo', 'config', 'state', 'journal', 'signing-key', 'allowed-signers'):
        parser.add_argument('--' + field, type=Path, required=True)
    parser.add_argument('--publish', action='store_true')
    args = parser.parse_args()
    try:
        if any(key.startswith('GIT_') and key != 'GIT_PAGER' for key in os.environ):
            raise ValueError('Run without inherited Git overrides')
        print(publisher.canonical_json(publish_ready(args)).decode(), end='')
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        parser.exit(1, f'Automatic catalog publication stopped ({type(error).__name__}).\n')


if __name__ == '__main__':
    main()
