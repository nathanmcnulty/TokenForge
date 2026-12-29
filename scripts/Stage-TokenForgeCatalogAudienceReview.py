#!/usr/bin/env python3
"""Stage and check an exact, private sign-in audience candidate."""

import argparse
import subprocess
import sys
from pathlib import Path

from tokenforge_lib.audience_review import draft_acceptance, preflight, stage, verify
from tokenforge_lib.review_files import ReviewInputError, encoded, output_transaction


class DraftArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        super().error('Invalid draft-acceptance arguments. See draft-acceptance --help.')


def main():
    # argparse can include raw argv in an error. Keep draft reasons private even on a syntax error.
    parser_type = DraftArgumentParser if 'draft-acceptance' in sys.argv[1:] else argparse.ArgumentParser
    parser = parser_type(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for mode in ('stage', 'verify', 'preflight', 'draft-acceptance'):
        command = commands.add_parser(mode, allow_abbrev=mode != 'draft-acceptance')
        command.add_argument('--catalog-repo', type=Path, default=Path('.'))
        command.add_argument('--review-bundle', type=Path, required=True)
        command.add_argument('--review-bundle-sha256', required=True)
        command.add_argument('--previous-candidate', type=Path)
        command.add_argument('--previous-candidate-sha256')
        if mode == 'preflight':
            command.set_defaults(rebase=True)
        else:
            command.add_argument('--rebase', action='store_true', help='Carry private audience decisions onto a newer public catalog')
        if mode == 'stage':
            command.add_argument('--acceptance', type=Path, required=True)
            command.add_argument('--acceptance-sha256', required=True)
            command.add_argument('--output', type=Path, required=True)
        elif mode == 'verify':
            command.add_argument('--candidate', type=Path, required=True)
            command.add_argument('--candidate-sha256', required=True)
        elif mode == 'draft-acceptance':
            command.add_argument('--accepted-on', required=True, metavar='YYYY-MM-DD')
            command.add_argument('--accept', action='append', nargs=3, default=[],
                                 metavar=('CASE_ID', 'CLAIM_SHA256', 'REASON'))
    args = parser.parse_args()
    if bool(args.previous_candidate) != bool(args.previous_candidate_sha256):
        parser.error('Supply --previous-candidate and --previous-candidate-sha256 together')
    if args.command == 'preflight' and not args.previous_candidate:
        parser.error('Preflight requires the pinned previous candidate')
    try:
        if args.command == 'draft-acceptance':
            raw = draft_acceptance(args)
            # Close this buffer before reporting success so a failed write is handled here.
            with open(sys.stdout.fileno(), 'wb', closefd=False) as output:
                output.write(raw)
            return
        if args.command == 'stage':
            result = output_transaction(args.output, lambda output: stage(args, output))
        elif args.command == 'verify':
            result = verify(args, args.candidate, args.candidate_sha256)
        else:
            result = preflight(args)
        print(encoded(result).decode('utf-8'), end='')
    except ReviewInputError as exc:
        parser.exit(1, f'error: {exc}\n')
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError):
        if args.command == 'draft-acceptance':
            parser.exit(1, 'error: draft inputs failed verification or stdout could not be written\n')
        parser.exit(1, 'error: candidate inputs failed verification or local Git staging\n')


if __name__ == '__main__':
    main()
