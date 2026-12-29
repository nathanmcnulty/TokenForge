"""Build and review one offline catalog candidate from an accepted AppId review run."""

import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

sys.dont_write_bytecode = True
from tokenforge_lib.appid_review_cases import assess
from tokenforge_lib.appid_review_inputs import json_text
from tokenforge_lib.appid_review_store import load_report
from tokenforge_lib.catalog_promotion import apply_case, finish_candidate, parse_time, preserve_additions
from tokenforge_lib.catalog_publication import review
from tokenforge_lib.catalog_quality import PublicCatalogReview
from tokenforge_lib.catalog_review import canonical_json
from tokenforge_lib.json_io import sha256_bytes
from tokenforge_offline_catalog import app_id_is_canonical


def stage(args):
    with closing(sqlite3.connect(args.state.resolve().as_uri() + '?mode=ro', uri=True)) as connection:
        report = load_report(connection, args.run)
    if report is None:
        raise ValueError('Review report is unavailable')
    if report['format'] != 'TokenForgeAppIdReviewReport' or report['schemaVersion'] != 1:
        raise ValueError('Unsupported AppId review report')
    if report['catalogCommit'] != args.expected_parent:
        raise ValueError('Review catalogCommit does not match --expected-parent')

    base = PublicCatalogReview(args.repo, args.expected_parent)
    documents, _ = base.snapshot()
    verified, excluded, ledger = [doc['Applications'] for doc in documents]
    dispositions_before = Counter(row['Disposition'] for row in excluded.values())
    cases = report['cases']
    bindings = report['reviewedEvidence']
    assessed = assess(cases, bindings, set(), (verified, excluded, ledger, {}), {})
    app_ids = sorted(set(args.app_id or cases))
    when = max(parse_time(report['issueUpdatedAt']),
               datetime.fromtimestamp(int(base._read('show', '-s', '--format=%ct', base.commit)), timezone.utc))
    promoting = {app for app in app_ids if assessed.get(app, {}).get('reviewState') == 'MicrosoftOwner'}
    preserve_additions(documents[1], promoting)
    staged, skipped, changed = [], {}, set()
    for app_id in app_ids:
        if not app_id_is_canonical(app_id):
            raise ValueError(f'Expected a canonical AppId: {app_id}')
        if app_id not in cases:
            raise ValueError(f'{app_id}: no case in the selected review run')
        case = assessed[app_id]
        for field in ('reviewState', 'activeEvidenceIds', 'declaredAudiences'):
            if case[field] != cases[app_id][field]:
                raise ValueError(f'{app_id}: review case disagrees with its active evidence ({field})')
        for key in case['activeEvidenceIds']:
            entry = bindings[key]
            if key != sha256_bytes(json_text(entry).encode()):
                raise ValueError(f'{app_id}: invalid reviewed evidence binding ID')
        updates, reason = apply_case(app_id, case, bindings, verified, excluded, ledger, when)
        if updates:
            staged.append(app_id)
            changed.update(updates)
        elif args.app_id and reason != 'Already matches eligible reviewed findings':
            raise ValueError(f'{app_id} is ineligible: {reason}')
        else:
            skipped[app_id] = reason
    if not changed:
        raise ValueError('No semantic catalog changes: ' + '; '.join(
            f'{app_id}: {reason}' for app_id, reason in skipped.items()))
    candidate = finish_candidate(base, documents, changed, dispositions_before, when, args.commit_message)
    receipt = review(args.repo, args.expected_parent, candidate)
    return {'expectedParent': args.expected_parent, 'candidate': candidate,
            'reviewSha256': sha256_bytes(receipt), 'stagedAppIds': staged, 'skipped': skipped}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--run', type=int, help='Review run number (default: latest)')
    parser.add_argument('--repo', default='.')
    parser.add_argument('--expected-parent', required=True)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument('--app-id', action='append', type=str.lower)
    selection.add_argument('--all-eligible', action='store_true')
    parser.add_argument('--commit-message', default='Stage reviewed TokenForge catalog updates')
    parser.add_argument('--output-review', type=Path, help='Write the staging summary to a new file')
    args = parser.parse_args()
    try:
        result = canonical_json(stage(args))
        if args.output_review:
            with args.output_review.open('xb') as output:
                output.write(result)
        else:
            sys.stdout.buffer.write(result)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, sqlite3.Error,
            subprocess.SubprocessError) as exc:
        parser.exit(2, f'Staging failed: {exc}\n')


if __name__ == '__main__':
    main()
