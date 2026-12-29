#!/usr/bin/env python3
"""Gate two pinned public catalog snapshots locally, without Git transport."""

import json
from pathlib import Path
import subprocess
import sys

from tokenforge_lib.catalog_quality_gate import evaluate
from tokenforge_lib.json_io import RedactedArgumentParser


def main():
    parser = RedactedArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--catalog-repo', required=True, type=Path)
    parser.add_argument('--baseline', required=True, help='Full local baseline commit ID')
    parser.add_argument('--candidate', required=True, help='Full local candidate commit ID')
    parser.add_argument('--as-of', required=True, help='Inclusive UTC date or UTC instant')
    parser.add_argument('--max-age-days', type=int, default=30)
    parser.add_argument('--exceptions', type=Path, help='Reviewed historical issues JSON')
    flags = [arg.partition('=')[0] for arg in sys.argv[1:] if arg.startswith('--')]
    if len(set(flags)) != len(flags):
        parser.error('Duplicate option')
    args = parser.parse_args()
    try:
        report = evaluate(args.catalog_repo, args.baseline, args.candidate, args.as_of,
                          args.max_age_days, args.exceptions)
        print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))
        return int(not report['passed'])
    except (ValueError, KeyError, AttributeError, TypeError, OSError, RecursionError, subprocess.TimeoutExpired):
        parser.exit(2, 'error: invalid policy, exceptions or local public catalog\n')


if __name__ == '__main__':
    raise SystemExit(main())
