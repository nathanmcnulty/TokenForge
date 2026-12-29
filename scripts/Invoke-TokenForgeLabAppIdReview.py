#!/usr/bin/env python3
"""Read the public #151 queue and collect bounded private lab readback evidence."""

import argparse
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

sys.dont_write_bytecode = True
from tokenforge_lib import lab_appid_review
from tokenforge_lib.lab_appid_readback import failure_phase


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--state-dir', type=Path, required=True)
    parser.add_argument('--repo', required=True)
    parser.add_argument('--limit', type=int, choices=range(1, 11), default=5)
    args = parser.parse_args()
    os.umask(0o077)
    if any(name.startswith('GIT_') and name != 'GIT_PAGER' for name in os.environ):
        parser.exit(1, 'Run the worker without inherited Git overrides\n')
    try:
        report = lab_appid_review.run(args)
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as exc:
        phase = failure_phase(exc)
        detail = f' during {phase}' if phase else ''
        parser.exit(1, f'Lab AppId review stopped{detail} ({type(exc).__name__})\n')
    print(json.dumps(report, sort_keys=True))
    return 2 if report['status'] == 'Partial' else 0


if __name__ == '__main__':
    sys.exit(main())
