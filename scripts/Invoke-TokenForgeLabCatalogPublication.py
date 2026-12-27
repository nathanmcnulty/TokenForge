"""Publish unambiguous, exact Microsoft-owner readbacks to TokenForge's data branch."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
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
REVIEW_PREFIX = '.legacy-empty-review-'
CONTRARY_OUTCOMES = {'OwnerOutsideRegistry', 'ManagedIdentity', 'OtherPrincipalType'}


class CorruptReceipt(ValueError):
    def __init__(self, path):
        self.run = path.parent.name
        self.reason = 'CorruptReadback' if path.name == 'readback.json' else 'CorruptReceipt'
        super().__init__(f'{self.reason} in {self.run}')


class ResolutionRefused(ValueError):
    """Operator-facing refusal with no private paths or evidence."""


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


def read_run(run, config, now, *, index=None, empty_pins=None):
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

    pins = {'readback.json': digest}
    reviewable = (empty_pins is not None and legacy and failure == 'LookupFailed' and not rows
                  and type(receipt['issue']) is int and receipt['checkedAt'] == checked.isoformat())
    incomplete = None
    if (run / 'issue.json').exists():
        snapshot, pins['issue.json'] = read_private(run / 'issue.json')
        historical, updated, _ = reviewer.read_snapshot(snapshot, lab.ISSUE)
        if (snapshot['issue'].get('node_id') != config['issueNodeId']
                or updated.replace(tzinfo=timezone.utc) > checked or not set(selected) <= historical.keys()
                or (not legacy and receipt['issueSha256'] != pins['issue.json'])):
            raise ValueError('Readback selection does not match its queued candidates')
        if reviewable:
            reviewable = (snapshot.keys() == {'issue'} and bool(historical)
                          and snapshot['issue'].keys() == {'number', 'html_url', 'node_id', 'updated_at', 'body'}
                          and type(snapshot['issue']['number']) is int)
    else:
        incomplete = 'IncompleteRun'
    records = lab.draft_records(rows, digest, checked.date().isoformat())
    if (run / 'reviewed-draft.json').exists():
        draft, pins['reviewed-draft.json'] = read_private(run / 'reviewed-draft.json')
        expected = {'format': 'TokenForgeReviewedAppIdEvidence', 'schemaVersion': 1,
                    'issue': lab.ISSUE, 'issuer': config['issuer'], 'records': records}
        if draft != expected:
            raise ValueError('Worker draft disagrees with its exact readback')
        if reviewable:
            reviewable = type(draft['schemaVersion']) is int and type(draft['issue']) is int
    else:
        incomplete = 'IncompleteRun'
    # A missing snapshot or draft takes precedence over the legacy failure.
    if legacy and failure and not incomplete:
        incomplete = 'UnboundPartial'
        if empty_pins is not None and reviewable:
            empty_pins.update(pins)
    if index is not None and not incomplete and not failure:
        index[run.name] = {
            'pins': pins,
            'summary': {key: receipt[key] for key in ('checkedAt', 'catalogCommit', 'rows')}}
    return receipt, digest, checked, records, incomplete


def index_digest(config, runs):
    # Bump the version whenever run validation or summary semantics change.
    payload = [1, config['issuer'], config['issueNodeId'], runs]
    return hashlib.sha256(json.dumps(payload, sort_keys=True, allow_nan=False).encode()).hexdigest()


def load_index(path, config, run_count):
    try:
        # Bound damaged input while allowing the cache to grow with the history.
        if lab.private_path(path).stat().st_size > 4096 * (run_count + 1):
            return {}
        index = lab.decode(path.read_bytes())
        runs = index['runs']
        if isinstance(runs, dict) and index['sha256'] == index_digest(config, runs):
            return runs
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        pass
    return {}


def indexed_run(run, config, now, cached, updated):
    if cached:
        pins = cached['pins']
        summary = cached['summary']
        checked = datetime.fromisoformat(summary['checkedAt'])
        try:
            # Verify all three private files even if size and mtime are unchanged.
            if checked <= now and all(
                    reviewer.read_bytes(lab.private_path(run / name))[1] == pins[name]
                    for name in ('readback.json', 'issue.json', 'reviewed-draft.json')):
                updated[run.name] = cached
                digest = pins['readback.json']
                records = lab.draft_records(summary['rows'], digest, checked.date().isoformat())
                return summary, digest, checked, records, None
        except (OSError, ValueError):
            # Let the normal validator classify missing, oversized or unsafe files.
            pass
    return read_run(run, config, now, index=updated)


def collect_evidence(state, config, base, current, now):
    path = state / '.run-index.json'
    runs = sorted(run for run in state.iterdir() if RUN_NAME.fullmatch(run.name))
    cached, updated = load_index(path, config, len(runs)), {}
    positive, contrary, sources, timestamps = {}, {}, {}, {}
    audiences, incomplete = {}, {}
    checked_catalogs = {base.commit}
    for run in runs:
        lab.private_path(run, directory=True)
        if not (run / 'readback.json').exists():
            continue
        receipt, digest, checked, records, missing = indexed_run(run, config, now, cached.get(run.name), updated)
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
    if updated != cached and not path.is_dir():
        lab.write_json(path, {'runs': updated, 'sha256': index_digest(config, updated)}, replace=True)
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


def read_transaction(work):
    """Validate the authorization, intent and result bindings of unfinished work."""
    lab.private_path(work, directory=True)
    authorization = work / 'authorization.json'
    attempt = work / 'attempted.json'
    if not authorization.exists():
        if attempt.exists() or (work / 'result.json').exists() or (work / 'resolution.json').exists():
            raise ValueError('Missing publication authorization')
        return None
    auth, pin = read_private(authorization)
    candidate = auth['candidate']
    if (auth['policy'] != 'PaseoMicrosoftOwnerV1' or auth.get('state', 'prepared') != 'prepared'
            or not re.fullmatch(r'[0-9a-f]{40}', candidate)
            or not re.fullmatch(r'[0-9a-f]{40}', auth['expectedParent'])
            or not re.fullmatch(r'[0-9a-f]{64}', auth['reviewSha256'])):
        raise ValueError('Invalid journal authorization')
    previous = None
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
        if (previous['state'] not in ('resolved-confirmed', 'resolved-abandoned')
                and (previous['state'] != 'reconciliation-required' or status != 'ReconciliationRequired')):
            raise ValueError('Invalid journal result')
        if 'state' in auth and not attempt.exists():
            raise ValueError('Missing publication attempt')
    if attempt.exists():
        intent, _ = read_private(attempt)
        if intent != {'state': 'attempted', 'authorizationSha256': pin}:
            raise ValueError('Publication attempt binding changed')
    return auth, pin, previous


def verify_review(repo, auth):
    digest = hashlib.sha256(publisher.review(repo, auth['expectedParent'], auth['candidate'])).hexdigest()
    if digest != auth['reviewSha256']:
        raise ValueError('Recovered commit disagrees with authorized review')


def observe_transaction(repo, work, tip, *, preflight=False):
    """Check one authorization against locally available objects without writing."""
    transaction = read_transaction(work)
    if not transaction:
        return None
    auth, pin, previous = transaction
    candidate = auth['candidate']
    if (work / 'resolution.json').exists() or (previous and previous['state'].startswith('resolved-')):
        audit, _ = read_private(work / 'resolution.json')
        original = audit.pop('previousResult')
        if (audit['authorizationSha256'] != pin or audit['receipt'] != work.name or audit['commit'] != candidate
                or audit['state'] not in ('resolved-confirmed', 'resolved-abandoned')
                or original['state'] != 'reconciliation-required' or original['commit'] != candidate
                or original['receipt'] != work.name or previous not in (original, audit)):
            raise ValueError('Invalid resolution binding')
        # If interrupted after saving the audit, reconcile finishes the result replacement.
        if previous == audit:
            return None
        if preflight:
            return dict(previous, reason='ResolutionPending')
        return audit
    if 'state' in auth and not (work / 'attempted.json').exists():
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
    verify_review(repo, auth)
    return dict(observed, state='confirmed', receipt=work.name)


def resolve_reconciliation(args):
    name, decision, note = args.resolve_reconciliation, args.resolution, args.note.strip()
    if (not re.fullmatch(r'review-[A-Za-z0-9_-]+', name)
            or decision not in ('confirmed', 'abandoned') or not 1 <= len(note) <= 1000):
        raise ResolutionRefused('Invalid transaction, resolution or note')
    lab.load_config(args.config)
    state = lab.private_path(args.state, directory=True)
    journal = lab.private_path(args.journal, directory=True)
    with lab.worker_lock(state):
        work = journal / name
        transaction = read_transaction(work) if work.exists() else None
        if not transaction:
            raise ResolutionRefused('Expected a pending reconciliation')
        auth, pin, previous = transaction
        if not previous or previous['state'] != 'reconciliation-required' or (work / 'resolution.json').exists():
            raise ResolutionRefused('Expected a pending reconciliation')
        tip = publisher.remote_tip(args.repo)
        publisher.fetch_tip(args.repo, tip)
        candidate = auth['candidate']
        observed = publisher.publication_observation(args.repo, candidate, tip, fetched=True)
        if bool(observed) != (decision == 'confirmed'):
            raise ResolutionRefused('Resolution disagrees with publication history')
        if not observed and publisher.OfflineCatalog(args.repo, tip)._read(
                'rev-parse', '--is-shallow-repository').strip() != b'false':
            raise ResolutionRefused('Cannot establish absence in shallow history')
        verify_review(args.repo, auth)
        if publisher.remote_tip(args.repo) != tip:
            raise ResolutionRefused('Publication tip changed during resolution')
        result = {'state': 'resolved-' + decision, 'status': 'Resolved' + decision.title(),
                  'receipt': name, 'commit': candidate, 'tip': tip, 'authorizationSha256': pin,
                  'resolvedAt': datetime.now(timezone.utc).isoformat(), 'note': note}
        lab.write_json(work / 'resolution.json', dict(result, previousResult=previous))
        save_result(work, result)
        # Keep the operator's private note out of cron output.
        return {key: value for key, value in result.items() if key != 'note'}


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


def legacy_review(run, pins, reviewed_at, note):
    audit = {'format': 'TokenForgeLegacyEmptyReviewV1', 'run': run.name, 'pins': pins,
             'reviewedAt': reviewed_at, 'note': note}
    audit['sha256'] = hashlib.sha256(publisher.canonical_json(audit)).hexdigest()
    return audit


def read_legacy_review(path, run, pins, checked, now):
    audit, digest = read_private(path)
    stamp, note = audit['reviewedAt'], audit['note']
    reviewed = datetime.fromisoformat(stamp)
    if (not pins or reviewed.utcoffset() != timezone.utc.utcoffset(None)
            or not checked <= reviewed <= now or stamp != reviewed.isoformat()
            or not isinstance(note, str) or not 1 <= len(note) <= 1000 or note != note.strip()):
        raise ResolutionRefused('Invalid legacy empty review')
    expected = legacy_review(run, pins, stamp, note)
    if digest != hashlib.sha256(publisher.canonical_json(expected)).hexdigest():
        raise ResolutionRefused('Invalid legacy empty review')
    return audit


def resolve_legacy_empty(args):
    name, note = args.resolve_legacy_empty, args.note.strip()
    if not RUN_NAME.fullmatch(name) or not 1 <= len(note) <= 1000:
        raise ResolutionRefused('Invalid run or note')
    config = lab.load_config(args.config)
    state = lab.private_path(args.state, directory=True)
    with lab.worker_lock(state):
        if 'registration-pending.json' in os.listdir(state):
            raise ResolutionRefused('Registration pending')
        run = lab.private_path(state / name, directory=True)
        now = datetime.now(timezone.utc)
        pins = {}
        _, _, checked, _, _ = read_run(run, config, now, empty_pins=pins)
        if pins != {'readback.json': args.readback_sha256, 'issue.json': args.issue_sha256,
                    'reviewed-draft.json': args.draft_sha256}:
            raise ResolutionRefused('Expected a complete legacy empty lookup failure matching all three pins')
        path = state / f'{REVIEW_PREFIX}{name}.json'
        if os.path.lexists(path):
            audit = read_legacy_review(path, run, pins, checked, now)
            if audit['note'] != note:
                raise ResolutionRefused('Existing review has a different note')
            status = 'AlreadyAcknowledged'
        else:
            audit = legacy_review(run, pins, now.isoformat(), note)
            lab.write_json(path, audit, exclusive=True)
            status = 'Acknowledged'
        return {'status': status, 'run': name, 'reviewedAt': audit['reviewedAt']}


def preflight(args):
    """Inspect a point-in-time snapshot. Never lock, fetch, sign, or save observations."""
    config = lab.load_config(args.config)
    state = lab.private_path(args.state, directory=True)
    journal = lab.private_path(args.journal, directory=True)
    runs, partial_runs, acknowledged, transactions = [], [], [], []
    now = datetime.now(timezone.utc)
    entries = set(os.listdir(state))
    pending = 'registration-pending.json' in entries
    names = {name for name in entries if RUN_NAME.fullmatch(name)}
    # Include orphaned reviews even if the original run was moved or deleted.
    for entry in entries:
        if entry.startswith(REVIEW_PREFIX):
            name = entry.removeprefix(REVIEW_PREFIX).removesuffix('.json')
            if entry.endswith('.json') and RUN_NAME.fullmatch(name):
                names.add(name)
            else:
                runs.append({'reason': 'InvalidLegacyEmptyReview'})
    for name in sorted(names):
        run = state / name
        review = state / f'{REVIEW_PREFIX}{name}.json'
        try:
            lab.private_path(run, directory=True)
            if not (run / 'readback.json').exists():
                reason = 'IncompleteRun'
            else:
                pins = {}
                receipt, _, checked, _, reason = read_run(run, config, now, empty_pins=pins)
                if review.name in entries and reason != 'IncompleteRun':
                    try:
                        audit = read_legacy_review(review, run, pins, checked, now)
                    except (OSError, ValueError, KeyError, TypeError, AttributeError):
                        reason = 'InvalidLegacyEmptyReview'
                    else:
                        acknowledged.append({'run': name, 'reviewedAt': audit['reviewedAt']})
                        reason = None
                elif not reason and receipt['failure']:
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
    blocked = pending or bool(runs) or any(row['status'] == 'ReconciliationRequired' for row in transactions)
    report = {'status': 'Blocked' if blocked else 'Clear', 'catalogCommit': tip,
              'registrationPending': pending, 'acknowledgedRuns': acknowledged,
              'runs': runs, 'partialRuns': partial_runs, 'transactions': transactions}
    if tip is None:
        report.update(status='Blocked', reason='RemoteTipUnavailable')
    return report


def publish_ready(args):
    config = lab.load_config(args.config)
    state = lab.private_path(args.state, directory=True)
    journal = lab.private_path(args.journal, directory=True)
    with lab.worker_lock(state):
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
        approval = hashlib.sha256(diff).hexdigest()
        proposals = upstream_review(proposal_inputs, app_ids, candidate)
        work = None

        def authorize(decision):
            nonlocal work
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
            if lab.write_json(work / 'catalog-review.json', review) != approval:
                raise ValueError('Stored review differs from the exact catalog review')
            if proposals['sources']:
                lab.write_json(work / 'upstream-review.json', proposals)
            lab.sync_directory(journal)
            pin = journal_entry(work / 'authorization.json', {
                'state': 'prepared', 'policy': 'PaseoMicrosoftOwnerV1',
                'candidate': candidate, 'expectedParent': parent, 'reviewSha256': approval,
                'quality': decision, 'sourceRuns': {digest: sources[digest] for digest in sorted(source_pins)}})
            if args.publish:
                journal_entry(work / 'attempted.json', {'state': 'attempted', 'authorizationSha256': pin})
            diagnostics['quality'] = decision

        if args.publish:
            try:
                outcome = publisher.publish(args.repo, parent, candidate, approval, before_push=authorize)
            except (OSError, ValueError, subprocess.SubprocessError):
                if work is not None and (work / 'attempted.json').exists():
                    save_result(work, {'state': 'reconciliation-required', 'status': 'ReconciliationRequired',
                                       'commit': candidate, 'receipt': work.name})
                raise
            if work is None:
                # Another writer already published this exact object. No local attempt.
                return outcome
            result = dict(outcome, state='confirmed')
        else:
            authorize(publisher.publication_quality(args.repo, review))
            result = {'state': 'prepared', 'status': 'Ready', 'commit': candidate}
        result.update(**diagnostics, promotions=len(app_ids), receipt=work.name, upstreamSources=len(proposals['sources']))
        return save_result(work, result)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for field in ('repo', 'config', 'state', 'journal'):
        parser.add_argument('--' + field, type=Path, required=True)
    parser.add_argument('--signing-key', type=Path)
    parser.add_argument('--allowed-signers', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--publish', action='store_true')
    mode.add_argument('--preflight', action='store_true', help='Inspect receipts and remote tip without writing')
    mode.add_argument('--resolve-reconciliation', metavar='REVIEW_ID', help='Record one audited operator decision')
    mode.add_argument('--resolve-legacy-empty', metavar='RUN_ID',
                      help='Acknowledge one empty legacy lookup failure offline')
    for field in ('readback', 'issue', 'draft'):
        parser.add_argument('--' + field + '-sha256', help='Exact file digest for --resolve-legacy-empty')
    parser.add_argument('--resolution', choices=('confirmed', 'abandoned'))
    parser.add_argument('--note', help='Private reason for the resolution (1 to 1000 characters)')
    args = parser.parse_args()
    pins = (args.readback_sha256, args.issue_sha256, args.draft_sha256)
    if args.resolve_legacy_empty is not None:
        if args.resolution is not None or not all(re.fullmatch('[0-9a-f]{64}', pin or '') for pin in pins):
            parser.error('--resolve-legacy-empty requires three lowercase SHA-256 pins and no --resolution')
    elif any(pin is not None for pin in pins):
        parser.error('receipt pins require --resolve-legacy-empty')
    if args.resolve_reconciliation is not None or args.resolve_legacy_empty is not None:
        if not args.note or not 1 <= len(args.note.strip()) <= 1000:
            parser.error('resolution requires a nonblank --note of at most 1000 characters')
        if args.resolve_reconciliation is not None and not args.resolution:
            parser.error('--resolve-reconciliation requires --resolution')
    elif args.resolution is not None or args.note is not None:
        parser.error('--resolution and --note require a resolution action')
    elif not args.preflight and not (args.signing_key and args.allowed_signers):
        parser.error('--signing-key and --allowed-signers are required for preparation and publication')
    try:
        if any(key.startswith('GIT_') and key != 'GIT_PAGER' for key in os.environ):
            raise ValueError('Run without inherited Git overrides')
        if args.resolve_legacy_empty is not None:
            result = resolve_legacy_empty(args)
        elif args.resolve_reconciliation is not None:
            result = resolve_reconciliation(args)
        else:
            result = preflight(args) if args.preflight else publish_ready(args)
        print(publisher.canonical_json(result).decode(), end='')
        if (result.get('state') == 'reconciliation-required' or result.get('runs')
                or (args.preflight and result['status'] == 'Blocked')):
            sys.exit(2)
    except publisher.QualityRefused as error:
        parser.exit(1, f'{error}\n')
    except ResolutionRefused as error:
        parser.exit(1, f'Resolution refused. {error}. Run --preflight to recheck.\n')
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        parser.exit(1, f'Automatic catalog publication stopped ({type(error).__name__}).\n')


if __name__ == '__main__':
    main()
