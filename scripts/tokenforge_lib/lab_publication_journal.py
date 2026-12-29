"""Reconcile and resolve durable catalog publication transactions."""

from datetime import datetime, timezone
import re
import subprocess

from tokenforge_lib import catalog_publication as publisher, lab_files
from tokenforge_lib.json_io import sha256_bytes
from tokenforge_lib.lab_publication_receipts import read_private
from tokenforge_lib.lab_state import (
    attempt_matches, authorization_candidate, CONFIRMED, LEGACY_TERMINAL, RESOLUTIONS, result_matches,
)
from tokenforge_offline_catalog import OfflineCatalog


class ResolutionRefused(ValueError):
    """Operator-facing refusal with no private paths or evidence."""


def journal_entry(path, document):
    return lab_files.write_json(path, document, replace=True)


def save_result(work, result):
    journal_entry(work / 'result.json', result)
    return result


def read_transaction(work):
    """Validate the authorization, intent and result bindings of unfinished work."""
    lab_files.private_path(work, directory=True)
    authorization = work / 'authorization.json'
    attempt = work / 'attempted.json'
    if not authorization.exists():
        if attempt.exists() or (work / 'result.json').exists() or (work / 'resolution.json').exists():
            raise ValueError('Missing publication authorization')
        return None
    auth, pin = read_private(authorization)
    candidate = authorization_candidate(auth)
    previous = None
    if (work / 'result.json').exists():
        previous, _ = read_private(work / 'result.json')
        if not result_matches(previous, candidate, work.name):
            raise ValueError('Journal result binding changed')
        status = previous['status']
        if 'state' not in previous and 'state' not in auth and status in LEGACY_TERMINAL:
            return None
        if (previous['state'] == 'confirmed' and status in CONFIRMED
                or previous['state'] == 'prepared' and status == 'Ready' and not attempt.exists()):
            return None
        if (previous['state'] not in RESOLUTIONS
                and (previous['state'] != 'reconciliation-required' or status != 'ReconciliationRequired')):
            raise ValueError('Invalid journal result')
        if 'state' in auth and not attempt.exists():
            raise ValueError('Missing publication attempt')
    if attempt.exists():
        intent, _ = read_private(attempt)
        if not attempt_matches(intent, pin):
            raise ValueError('Publication attempt binding changed')
    return auth, pin, previous


def verify_review(repo, auth):
    digest = sha256_bytes(publisher.review(repo, auth['expectedParent'], auth['candidate']))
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
                or audit['state'] not in RESOLUTIONS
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
    lab_files.load_config(args.config)
    state = lab_files.private_path(args.state, directory=True)
    journal = lab_files.private_path(args.journal, directory=True)
    with lab_files.worker_lock(state):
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
        if not observed and OfflineCatalog(args.repo, tip)._read(
                'rev-parse', '--is-shallow-repository').strip() != b'false':
            raise ResolutionRefused('Cannot establish absence in shallow history')
        verify_review(args.repo, auth)
        if publisher.remote_tip(args.repo) != tip:
            raise ResolutionRefused('Publication tip changed during resolution')
        result = {'state': 'resolved-' + decision, 'status': 'Resolved' + decision.title(),
                  'receipt': name, 'commit': candidate, 'tip': tip, 'authorizationSha256': pin,
                  'resolvedAt': datetime.now(timezone.utc).isoformat(), 'note': note}
        lab_files.write_json(work / 'resolution.json', dict(result, previousResult=previous))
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
