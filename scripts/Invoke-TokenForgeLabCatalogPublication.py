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


class CorruptReceipt(ValueError):
    def __init__(self, path):
        self.run = path.parent.name
        self.reason = 'CorruptReadback' if path.name == 'readback.json' else 'CorruptReceipt'
        super().__init__(f'{self.reason} in {self.run}')


def read_private(path):
    lab.private_path(path)
    try:
        raw, digest = reviewer.read_bytes(path)
        document = lab.decode(raw)
    except (ValueError, RecursionError) as error:
        raise CorruptReceipt(path) from error
    if not isinstance(document, dict):
        raise CorruptReceipt(path)
    return document, digest


def read_run(run, config, now):
    receipt, digest = read_private(run / 'readback.json')
    fields = {'checkedAt', 'catalogCommit', 'issue', 'rows', 'failure'}
    selection = {'selectedAppIds', 'completedCount', 'issueSha256'}
    if (set(receipt) not in (fields, fields | selection) or receipt['issue'] != lab.ISSUE
            or not isinstance(receipt['catalogCommit'], str)
            or not re.fullmatch(r'[0-9a-f]{40}', receipt['catalogCommit'])
            or not isinstance(receipt['rows'], list)):
        raise CorruptReceipt(run / 'readback.json')
    try:
        checked = datetime.fromisoformat(receipt['checkedAt'])
    except (TypeError, ValueError) as error:
        raise CorruptReceipt(run / 'readback.json') from error
    if checked.utcoffset() != timezone.utc.utcoffset(None) or checked > now:
        raise ValueError('Invalid worker receipt time')
    rows, failure = receipt['rows'], receipt['failure']
    legacy = set(receipt) == fields
    if legacy:
        # An older partial receipt cannot establish which ID failed or the original order.
        if failure not in (None, 'LookupFailed', 'RegistrationUncertain') or (failure and len(rows) > 9):
            raise ValueError('Unexpected readback completion status')
        selected = [row['appId'] for row in rows]
    else:
        selected = receipt['selectedAppIds']
        if (type(receipt['completedCount']) is not int or receipt['completedCount'] != len(rows)
                or not re.fullmatch(r'[0-9a-f]{64}', receipt['issueSha256'])):
            raise ValueError('Invalid selection binding')
    if (not isinstance(selected, list) or len(selected) > 10 or not all(map(lab.app_id_is_canonical, selected))
            or len(set(selected)) != len(selected) or (not selected and not (legacy and failure))):
        raise ValueError('Invalid worker selection')
    lab.validate_rows({'rows': rows, 'failure': None if legacy else failure}, selected)

    incomplete = None
    if (run / 'issue.json').exists():
        snapshot, issue_pin = read_private(run / 'issue.json')
        historical, updated, _ = reviewer.read_snapshot(snapshot, lab.ISSUE)
        if (snapshot['issue'].get('node_id') != config['issueNodeId']
                or updated.replace(tzinfo=timezone.utc) > checked or not set(selected) <= historical.keys()
                or (not legacy and receipt['issueSha256'] != issue_pin)):
            raise ValueError('Readback selection does not match its queued candidates')
    else:
        incomplete = 'IncompleteRun'
    records = lab.draft_records(rows, digest, checked.date().isoformat())
    if (run / 'reviewed-draft.json').exists():
        draft, _ = read_private(run / 'reviewed-draft.json')
        expected = {'format': 'TokenForgeReviewedAppIdEvidence', 'schemaVersion': 1,
                    'issue': lab.ISSUE, 'issuer': config['issuer'], 'records': records}
        if draft != expected:
            raise ValueError('Worker draft disagrees with its exact readback')
    else:
        incomplete = 'IncompleteRun'
    if legacy and failure:
        incomplete = 'UnboundPartial'
    return receipt, digest, checked, records, incomplete


def collect_evidence(state, config, base, current, now):
    positive, contrary, sources, timestamps = {}, {}, {}, {}
    audiences, incomplete = {}, {}
    checked_catalogs = {base.commit}
    for run in sorted(state.iterdir()):
        if not RUN_NAME.fullmatch(run.name):
            continue
        lab.private_path(run, directory=True)
        if not (run / 'readback.json').exists():
            continue
        receipt, digest, checked, records, missing = read_run(run, config, now)
        if receipt['catalogCommit'] not in checked_catalogs:
            base._read('merge-base', '--is-ancestor', receipt['catalogCommit'], base.commit)
            checked_catalogs.add(receipt['catalogCommit'])
        # Incomplete runs can veto a promotion but never supply positive evidence.
        for row in receipt['rows']:
            app = row['appId']
            if app not in current:
                continue
            if row['outcome'] in CONTRARY_OUTCOMES:
                contrary[app] = row['outcome']
            if row['audience'] is not None:
                audiences.setdefault(app, set()).add(row['audience'])
            if missing and row['outcome'] == 'MicrosoftOwner':
                incomplete[app] = missing
        if missing:
            continue
        for binding in records:
            app = binding['appId']
            if app in current and binding['outcome'] in ('MicrosoftOwner', 'Audience'):
                positive.setdefault(app, []).append(binding)
                sources[digest] = run.name
                timestamps[digest] = checked
    blocked = {app: reason for app, reason in incomplete.items() if app not in positive}
    for app in list(positive):
        if app in contrary or len(audiences.get(app, ())) > 1:
            blocked[app] = contrary.get(app, 'AudienceConflict')
            del positive[app]
    return positive, sources, timestamps, blocked


def assert_public_diff(receipt, apps, expected, additions=None):
    files = receipt['changes']
    if set(files) - set(publisher.CATALOG_FILES):
        raise ValueError('Unexpected automatic publication file')
    for index, name in enumerate(publisher.CATALOG_FILES):
        change = files.get(name, {'applications': {}, 'metadata': {}})
        if set(change['applications']) != (set(apps) if index != 1 else expected):
            raise ValueError('Automatic publication AppIDs differ from authorized candidates')
        allowed_metadata = {'UpdatedAt', 'Summary'} if index == 1 else {'UpdatedAt'}
        if index == 1 and additions is not None:
            if change['metadata'].get('PublicAdditions') != {
                    'before': None, 'after': additions, 'added': True, 'removed': False}:
                raise ValueError('Automatic publication changed legacy provenance')
            allowed_metadata.add('PublicAdditions')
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


def journal_entry(path, document):
    return lab.write_json(path, document, replace=True)


def save_result(work, result):
    journal_entry(work / 'result.json', result)
    return result


def observe_transaction(repo, work, tip, *, preflight=False):
    """Check one authorization against locally available objects without writing."""
    lab.private_path(work, directory=True)
    authorization = work / 'authorization.json'
    attempt = work / 'attempted.json'
    if not authorization.exists():
        if attempt.exists() or (work / 'result.json').exists():
            raise ValueError('Missing publication authorization')
        return None
    auth, pin = read_private(authorization)
    candidate = auth['candidate']
    if (auth['policy'] != 'PaseoMicrosoftOwnerV1' or auth.get('state', 'prepared') != 'prepared'
            or not re.fullmatch(r'[0-9a-f]{40}', candidate)
            or not re.fullmatch(r'[0-9a-f]{40}', auth['expectedParent'])
            or not re.fullmatch(r'[0-9a-f]{64}', auth['reviewSha256'])):
        raise ValueError('Invalid journal authorization')
    if (work / 'result.json').exists():
        previous, _ = read_private(work / 'result.json')
        if previous['commit'] != candidate or previous['receipt'] != work.name:
            raise ValueError('Journal result binding changed')
        status = previous['status']
        if 'state' not in previous and 'state' not in auth and status in ('Published', 'AlreadyPublished', 'Ready'):
            return None
        if (previous['state'] == 'confirmed' and status in ('Published', 'AlreadyPublished', 'PublishedThenAdvanced')
                or previous['state'] == 'prepared' and status == 'Ready' and not attempt.exists()):
            return None
        if previous['state'] != 'reconciliation-required' or status != 'ReconciliationRequired':
            raise ValueError('Invalid journal result')
        if 'state' in auth and not attempt.exists():
            raise ValueError('Missing publication attempt')
    if attempt.exists():
        intent, _ = read_private(attempt)
        if intent != {'state': 'attempted', 'authorizationSha256': pin}:
            raise ValueError('Publication attempt binding changed')
    elif 'state' in auth:
        # New writers persist intent before dispatch. Older writers had no such marker.
        return {'state': 'prepared', 'status': 'Ready', 'commit': candidate, 'receipt': work.name}
    observed = None
    if tip is not None and tip != auth['expectedParent']:
        try:
            observed = publisher.publication_observation(repo, candidate, tip, fetched=True)
        except (ValueError, subprocess.SubprocessError):
            if not preflight:
                raise
            # A newer remote tip may be absent locally. Never fetch it in preflight.
            return {'state': 'reconciliation-required', 'status': 'ReconciliationRequired',
                    'commit': candidate, 'tip': tip, 'receipt': work.name, 'reason': 'UnverifiedAncestry'}
    if not observed:
        return {'state': 'reconciliation-required', 'status': 'ReconciliationRequired',
                'commit': candidate, 'tip': tip, 'receipt': work.name}
    digest = hashlib.sha256(publisher.review(repo, auth['expectedParent'], candidate)).hexdigest()
    if digest != auth['reviewSha256']:
        raise ValueError('Recovered commit disagrees with authorized review')
    return dict(observed, state='confirmed', receipt=work.name)


def reconcile(repo, journal, tip):
    recovered = unresolved = None
    for work in sorted(journal.glob('review-*')):
        result = observe_transaction(repo, work, tip)
        if result:
            save_result(work, result)
            if result['state'] == 'reconciliation-required':
                unresolved = result
            elif result['state'] == 'confirmed':
                recovered = result
    return unresolved or recovered


def preflight(args):
    """Inspect a point-in-time snapshot. Never lock, fetch, sign, or save observations."""
    config = lab.load_config(args.config)
    state = lab.private_path(args.state, directory=True)
    journal = lab.private_path(args.journal, directory=True)
    runs, partial_runs, transactions = [], [], []
    now = datetime.now(timezone.utc)
    for run in sorted(state.iterdir()):
        if not RUN_NAME.fullmatch(run.name):
            continue
        try:
            lab.private_path(run, directory=True)
            if not (run / 'readback.json').exists():
                reason = 'IncompleteRun'
            else:
                receipt, _, _, _, reason = read_run(run, config, now)
                if not reason and receipt['failure']:
                    partial_runs.append({'run': run.name, 'failure': receipt['failure']})
        except CorruptReceipt as error:
            reason = error.reason
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            reason = 'InvalidRun'
        if reason:
            runs.append({'run': run.name, 'reason': reason})
    try:
        tip = publisher.remote_tip(args.repo)
    except (OSError, ValueError, subprocess.SubprocessError):
        tip = None
    for work in sorted(journal.glob('review-*')):
        try:
            result = observe_transaction(args.repo, work, tip, preflight=True)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
            result = {'receipt': work.name, 'status': 'ReconciliationRequired', 'reason': 'UnverifiableJournal'}
        if result:
            transactions.append(result)
    blocked = bool(runs) or any(row['status'] == 'ReconciliationRequired' for row in transactions)
    report = {'status': 'Blocked' if blocked else 'Clear', 'catalogCommit': tip,
              'runs': runs, 'partialRuns': partial_runs, 'transactions': transactions}
    if tip is None:
        report.update(status='Blocked', reason='RemoteTipUnavailable')
    return report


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
        publisher.fetch_tip(args.repo, parent)
        recovered = reconcile(args.repo, journal, parent)
        if recovered:
            return recovered
        base = publisher.PublicCatalogReview(args.repo, parent)
        documents, _ = base.snapshot()
        verified, excluded, ledger = [doc['Applications'] for doc in documents]
        snapshot = lab.read_queue(config['issueNodeId'])
        queue, _, _ = reviewer.read_snapshot(snapshot, lab.ISSUE)
        try:
            eligible, sources, timestamps, blocked = collect_evidence(
                state, config, base, queue.keys() - verified.keys(), datetime.now(timezone.utc))
        except CorruptReceipt as error:
            return {'status': 'Blocked', 'catalogCommit': parent, 'reasons': {error.reason: 1},
                    'runs': [{'run': error.run, 'reason': error.reason}]}
        # Do not override contrary catalog evidence in automatic publication.
        for app in list(eligible.keys() & excluded.keys()):
            observation = excluded[app].get('Evidence') or {}
            if (excluded[app].get('Disposition') not in ('Pending', 'CouldntAdd')
                    or observation.get('Result') in ('NonMicrosoftOwner', 'ManagedIdentity')
                    or observation.get('SignInAudience') not in (
                        {None} | {record.get('audience') for record in eligible[app]})):
                eligible.pop(app)
                blocked[app] = 'CatalogConflict'
        reasons = Counter(blocked.values())
        diagnostics = {'blocked': len(blocked), 'reasons': dict(reasons),
                       'contradicted': len(blocked) - reasons['IncompleteRun'] - reasons['UnboundPartial']}
        if not eligible:
            return {'status': 'Blocked' if blocked else 'NoWork', 'catalogCommit': parent, **diagnostics}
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
        additions = staging.preserve_additions(documents[1], app_ids)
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
        review = lab.decode(diff)
        assert_public_diff(review, app_ids, was_excluded, additions)
        approval = lab.write_json(work / 'catalog-review.json', review)
        proposals = upstream_review(proposal_inputs, app_ids, candidate)
        if proposals['sources']:
            lab.write_json(work / 'upstream-review.json', proposals)
        lab.sync_directory(journal)
        pin = journal_entry(work / 'authorization.json', {
            'state': 'prepared', 'policy': 'PaseoMicrosoftOwnerV1',
            'candidate': candidate, 'expectedParent': parent, 'reviewSha256': approval,
            'sourceRuns': {digest: sources[digest] for digest in sorted(source_pins)}})
        result = {'state': 'prepared', 'status': 'Ready', 'commit': candidate}
        if args.publish:
            journal_entry(work / 'attempted.json', {'state': 'attempted', 'authorizationSha256': pin})
            try:
                result = dict(publisher.publish(args.repo, parent, candidate, approval), state='confirmed')
            except (OSError, ValueError, subprocess.SubprocessError):
                save_result(work, {'state': 'reconciliation-required', 'status': 'ReconciliationRequired',
                                   'commit': candidate, 'receipt': work.name})
                raise
        result.update(**diagnostics, promotions=len(app_ids), receipt=work.name, upstreamSources=len(proposals['sources']))
        return save_result(work, result)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ('repo', 'config', 'state', 'journal'):
        parser.add_argument('--' + field, type=Path, required=True)
    parser.add_argument('--signing-key', type=Path)
    parser.add_argument('--allowed-signers', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--publish', action='store_true')
    mode.add_argument('--preflight', action='store_true', help='Inspect receipts and remote tip without writing')
    args = parser.parse_args()
    if not args.preflight and not (args.signing_key and args.allowed_signers):
        parser.error('--signing-key and --allowed-signers are required unless using --preflight')
    try:
        if any(key.startswith('GIT_') and key != 'GIT_PAGER' for key in os.environ):
            raise ValueError('Run without inherited Git overrides')
        result = preflight(args) if args.preflight else publish_ready(args)
        print(publisher.canonical_json(result).decode(), end='')
        if (result.get('state') == 'reconciliation-required' or result.get('runs')
                or (args.preflight and result['status'] == 'Blocked')):
            sys.exit(2)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        parser.exit(1, f'Automatic catalog publication stopped ({type(error).__name__}).\n')


if __name__ == '__main__':
    main()
