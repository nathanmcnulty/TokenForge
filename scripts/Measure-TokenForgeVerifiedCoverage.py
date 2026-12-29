#!/usr/bin/env python3
"""Report verified catalog coverage from explicitly selected, committed public exports."""

import argparse
import json
import subprocess
from pathlib import Path

from tokenforge_offline_catalog import OfflineCatalog
from tokenforge_lib.verified_coverage import RECEIPT_PATHS, build_report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, default=Path('.'))
    parser.add_argument('--catalog-commit', required=True, help='Full pinned catalog commit SHA')
    parser.add_argument('--scope-chunk', action='append', default=[],
                        help='Committed weekly scope chunk (scopes/chunk-NNNN.json) or supplemental scope export '
                             '(observations/scopes-<hash12>.json), repeatable. Select all pinned scope exports '
                             'for complete coverage.')
    parser.add_argument('--coverage-receipt', action='append', default=[], choices=sorted(RECEIPT_PATHS),
                        help='Committed aggregate receipt path (repeatable)')
    args = parser.parse_args()
    try:
        report = build_report(OfflineCatalog(args.catalog_repo, args.catalog_commit),
                              args.scope_chunk, args.coverage_receipt)
    except (ValueError, KeyError, AttributeError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f'error: {exc}\n')
    print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
