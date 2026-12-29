#!/usr/bin/env python3
"""Replay minimized, operator-reviewed Entra grant and consent audit evidence."""

import argparse
import json
from pathlib import Path

from tokenforge_lib.grant_replay import normalize_snapshot, read_input, reconcile, replay


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, help='Private minimized JSON for one tenant')
    parser.add_argument('--snapshot', type=Path, help='Private minimized current grant snapshot for v2 replay')
    parser.add_argument('--same-tenant', action='store_true',
                        help='Attest that both files describe the same tenant')
    args = parser.parse_args()
    try:
        if args.same_tenant != (args.snapshot is not None):
            raise ValueError('--snapshot and --same-tenant must be supplied together')
        document = read_input(args.input, 'Audit')
        result = replay(document)
        if args.snapshot is not None:
            if result['SchemaVersion'] != 2:
                raise ValueError('Snapshot reconciliation requires schema v2 audit input')
            snapshot = normalize_snapshot(read_input(args.snapshot, 'Snapshot'))
            result = reconcile(result, document, snapshot)
    except ValueError as exc:
        parser.exit(1, f'error: {exc}\n')
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
