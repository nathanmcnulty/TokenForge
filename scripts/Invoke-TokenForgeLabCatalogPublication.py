"""Publish unambiguous, exact Microsoft-owner readbacks to TokenForge's data branch."""

import argparse
import os
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
from tokenforge_lib.catalog_publication import QualityRefused
from tokenforge_lib.catalog_review import canonical_json
from tokenforge_lib.json_io import is_sha256
from tokenforge_lib.lab_catalog_preflight import preflight, resolve_legacy_empty
from tokenforge_lib.lab_catalog_publication import publish_ready
from tokenforge_lib.lab_publication_journal import ResolutionRefused, resolve_reconciliation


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
        if args.resolution is not None or not all(is_sha256(pin) for pin in pins):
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
        print(canonical_json(result).decode(), end='')
        if (result.get('state') == 'reconciliation-required' or result.get('runs')
                or (args.preflight and result['status'] == 'Blocked')):
            sys.exit(2)
    except QualityRefused as error:
        parser.exit(1, f'{error}\n')
    except ResolutionRefused as error:
        parser.exit(1, f'Resolution refused. {error}. Run --preflight to recheck.\n')
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        parser.exit(1, f'Automatic catalog publication stopped ({type(error).__name__}).\n')


if __name__ == '__main__':
    main()
