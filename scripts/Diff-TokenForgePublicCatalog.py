#!/usr/bin/env python3
"""Compare retained public source observations to a published catalog, offline."""

import argparse
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import sys

from tokenforge_lib.catalog_diff import (
    backlog_claim_changes, claim_ledger, compare, load_review_state, review_handoff,
)
from tokenforge_offline_catalog import decode, OfflineCatalog


def interrupt_replay(_signum, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline-repo', type=Path, required=True)
    parser.add_argument('--baseline-commit', required=True)
    parser.add_argument('--observations', type=Path, required=True)
    parser.add_argument('--captures', type=Path)
    parser.add_argument('--native', type=Path)
    parser.add_argument('--review', action='store_true', help='Emit an offline ownership-review handoff')
    parser.add_argument('--review-state', type=Path, help='Prior nextState JSON or operator-maintained review state')
    parser.add_argument('--backlog-evidence', action='store_true',
                        help='Include full claim transitions for private analyst intake')
    args = parser.parse_args()
    catalog = OfflineCatalog(args.baseline_repo, args.baseline_commit)
    nonverified = catalog.partition(False)

    def load_ledger():
        return claim_ledger(catalog.partition(True)['Applications'], nonverified['Applications'])

    def project(name, sha256):
        if args.captures is None or not (capture := args.captures / (name + '.json')).is_file():
            raise FileNotFoundError(name)
        if args.native is None:
            raise ValueError('Changed captures require an approved local runtime')
        script = Path(__file__).with_name('Read-TokenForgeCatalogSourceClaims.ps1')
        result = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-File', str(script),
                                 '-Name', name, '-CapturePath', str(capture), '-Sha256', sha256,
                                 '-NativeExecutablePath', str(args.native)], capture_output=True, check=True, timeout=180)
        return decode(result.stdout)

    with args.observations.open('rb') as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError('Observation document exceeds 16 KiB')
    observations = decode(raw)
    review = args.review or args.review_state is not None
    state = load_review_state(args.review_state, catalog.commit) if review else None
    if review or args.backlog_evidence:
        evidence = {}
        conflicts = {} if args.backlog_evidence else None
        previous_handler = signal.signal(signal.SIGTERM, interrupt_replay)
        try:
            receipt = compare(nonverified, observations, load_ledger, project, evidence, conflicts)
        except KeyboardInterrupt:
            receipt = {'complete': False, 'newApplications': [],
                       'fieldChanges': None,
                       'coverageGaps': {row['source']: 'Interrupted' for row in nonverified['Upstream']},
                       'sources': {row['source']: {'status': 'Interrupted', 'url': row['url'],
                                                  'previousRevision': row['revision']}
                                   for row in nonverified['Upstream']}}
        finally:
            signal.signal(signal.SIGTERM, previous_handler)
        if review:
            receipt['review'] = review_handoff(receipt, state, evidence)
        if args.backlog_evidence:
            receipt['claimChanges'] = backlog_claim_changes(receipt, evidence)
            receipt['conflictEvidence'] = conflicts if receipt['complete'] else None
    else:
        receipt = compare(nonverified, observations, load_ledger, project)
    print(json.dumps({'format': 'TokenForgePublicCatalogDelta', 'schemaVersion': 1,
                      'baselineCommit': args.baseline_commit, 'revisionLabelsVerified': False, 'observationsSha256': hashlib.sha256(raw).hexdigest(),
                      **receipt}, sort_keys=True, indent=2))
    return 0 if receipt['complete'] else 2


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f'Catalog delta refused: {exc}')
