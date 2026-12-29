"""Inspect publication readiness and audit empty legacy worker runs."""

from datetime import datetime, timezone
import os
import subprocess

from tokenforge_lib import (
    catalog_publication as publisher, lab_files, lab_publication_journal as journal_store,
    lab_publication_receipts as receipts,
)
from tokenforge_lib.catalog_review import canonical_json
from tokenforge_lib.json_io import sha256_bytes
from tokenforge_lib.lab_publication_journal import ResolutionRefused
from tokenforge_lib.lab_state import preflight_report, RUN_NAME

REVIEW_PREFIX = '.legacy-empty-review-'


def legacy_review(run, pins, reviewed_at, note):
    audit = {'format': 'TokenForgeLegacyEmptyReviewV1', 'run': run.name, 'pins': pins,
             'reviewedAt': reviewed_at, 'note': note}
    audit['sha256'] = sha256_bytes(canonical_json(audit))
    return audit


def read_legacy_review(path, run, pins, checked, now):
    audit, digest = receipts.read_private(path)
    stamp, note = audit['reviewedAt'], audit['note']
    reviewed = datetime.fromisoformat(stamp)
    if (not pins or reviewed.utcoffset() != timezone.utc.utcoffset(None)
            or not checked <= reviewed <= now or stamp != reviewed.isoformat()
            or not isinstance(note, str) or not 1 <= len(note) <= 1000 or note != note.strip()):
        raise ResolutionRefused('Invalid legacy empty review')
    expected = legacy_review(run, pins, stamp, note)
    if digest != sha256_bytes(canonical_json(expected)):
        raise ResolutionRefused('Invalid legacy empty review')
    return audit


def resolve_legacy_empty(args):
    name, note = args.resolve_legacy_empty, args.note.strip()
    if not RUN_NAME.fullmatch(name) or not 1 <= len(note) <= 1000:
        raise ResolutionRefused('Invalid run or note')
    config = lab_files.load_config(args.config)
    state = lab_files.private_path(args.state, directory=True)
    with lab_files.worker_lock(state):
        if 'registration-pending.json' in os.listdir(state):
            raise ResolutionRefused('Registration pending')
        run = lab_files.private_path(state / name, directory=True)
        now = datetime.now(timezone.utc)
        pins = {}
        _, _, checked, _, _ = receipts.read_run(run, config, now, empty_pins=pins)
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
            lab_files.write_json(path, audit, exclusive=True)
            status = 'Acknowledged'
        return {'status': status, 'run': name, 'reviewedAt': audit['reviewedAt']}


def preflight(args):
    """Inspect a point-in-time snapshot. Never lock, fetch, sign, or save observations."""
    config = lab_files.load_config(args.config)
    state = lab_files.private_path(args.state, directory=True)
    journal = lab_files.private_path(args.journal, directory=True)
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
            lab_files.private_path(run, directory=True)
            if not (run / 'readback.json').exists():
                reason = 'IncompleteRun'
            else:
                pins = {}
                receipt, _, checked, _, reason = receipts.read_run(run, config, now, empty_pins=pins)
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
        except receipts.CorruptReceipt as error:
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
            result = journal_store.observe_transaction(args.repo, work, tip, preflight=True)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
            result = {'receipt': work.name, 'status': 'ReconciliationRequired', 'reason': 'UnverifiableJournal'}
        if result:
            transactions.append(result)
    return preflight_report(tip, pending, acknowledged, runs, partial_runs, transactions)
