#!/usr/bin/env python3
"""Compare two reviewed, hash-pinned TokenForge client audits offline."""

import argparse
import json
from datetime import date
from pathlib import Path

from tokenforge_lib.audit_comparison import load_audit, summarize


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for side in ('baseline', 'current'):
        parser.add_argument(f'--{side}', type=Path, required=True)
        parser.add_argument(f'--{side}-sha256', required=True)
    parser.add_argument('--as-of', type=date.fromisoformat, help='UTC date for review ages, YYYY-MM-DD')
    parser.add_argument('--stale-after-days', type=int, default=365)
    args = parser.parse_args()
    if args.stale_after_days < 1:
        parser.error('--stale-after-days must be at least one')
    try:
        report = summarize(load_audit(args.baseline, args.baseline_sha256),
                           load_audit(args.current, args.current_sha256),
                           args.baseline_sha256, args.current_sha256, args.as_of, args.stale_after_days)
        print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as exc:
        parser.exit(1, f'error: {exc}\n')


if __name__ == '__main__':
    main()
