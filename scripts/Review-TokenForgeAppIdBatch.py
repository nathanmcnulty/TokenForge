#!/usr/bin/env python3
"""Review a pinned issue batch against local, retained AppId evidence."""

import argparse
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

from tokenforge_lib.appid_review_cases import public_fallback_batch
from tokenforge_lib.appid_review_inputs import json_text
from tokenforge_lib.appid_review_store import acknowledge, initialize, load_report, read_queue, run_job


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, required=True, help='Local SQLite database, one per issue')
    parser.add_argument('--allowed-signers', type=Path, help='Trusted SSH allowed-signers file outside the inbox')
    parser.add_argument('--repo', type=Path, default=Path.cwd(), help='Local repository with pinned Git objects')
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument('--job', type=Path, help='Read an atomically delivered job manifest and record the result')
    operation.add_argument('--inbox', type=Path, help='Process ready *.job.json manifests in filename order')
    operation.add_argument('--report', nargs='?', type=int, const=0, metavar='RUN', help='Print the latest or numbered report')
    operation.add_argument('--queue', action='store_true', help='Print current unacknowledged decisions')
    operation.add_argument('--ack', nargs=2, metavar=('APP_ID', 'FINGERPRINT'), help='Acknowledge one current decision')
    parser.add_argument('--public-fallback-limit', type=int, metavar='N',
                        help='With --report RUN, print up to N unreviewed issue #151 AppIds for local public review')
    args = parser.parse_args()
    if args.public_fallback_limit is not None and (
            args.public_fallback_limit <= 0 or args.report is None or args.report <= 0):
        parser.error('--public-fallback-limit requires a positive limit and an explicit positive --report RUN')
    results = []
    inbox_job = None
    try:
        if args.job or args.inbox:
            if args.inbox and not args.inbox.is_dir():
                raise ValueError('Review inbox is unavailable')
            paths = [args.job] if args.job else sorted(args.inbox.glob('*.job.json'))
            with sqlite3.connect(args.state, timeout=30, isolation_level='IMMEDIATE') as connection:
                for path in paths:
                    if args.inbox:
                        inbox_job = path
                    with connection:
                        connection.execute('BEGIN IMMEDIATE')
                        initialize(connection)
                        outcome = run_job(connection, args.repo, path, args.allowed_signers)
                    if args.job or outcome['status'] != 'unchanged':
                        results.append(outcome)
                    inbox_job = None
            result = results[0] if args.job else {'accepted': results}
        elif args.ack:
            with sqlite3.connect(args.state.resolve().as_uri() + '?mode=rw', uri=True, timeout=30) as connection:
                result = acknowledge(connection, *args.ack)
        else:
            with sqlite3.connect(args.state.resolve().as_uri() + '?mode=ro', uri=True) as connection:
                result = load_report(connection, args.report or None)
                if result is None:
                    raise ValueError('Review report is unavailable')
                if args.queue:
                    result = read_queue(connection, result)
                elif args.public_fallback_limit is not None:
                    result = public_fallback_batch(result, args.report, args.public_fallback_limit)
        print(json_text(result))
    except (ValueError, OSError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired, sqlite3.Error) as error:
        if args.inbox and results:
            print(json_text({'accepted': results}))
        if inbox_job is None:
            print(f'Review failed: {error}', file=sys.stderr)
        else:
            print(f'Review failed for inbox job {str(inbox_job)!r}: {error}. '
                  'To continue, correct the problem or move this manifest out of the inbox, then retry.',
                  file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
