#!/usr/bin/env python3
"""Create a deterministic, synthetic split catalog in a new local Git repository."""

import argparse
import json
from pathlib import Path
import subprocess

from tokenforge_lib.catalog_history_fixture import generate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='New repository directory')
    args = parser.parse_args()
    try:
        print(json.dumps(generate(args.output), sort_keys=True, indent=2))
    except (OSError, subprocess.SubprocessError):
        parser.exit(1, 'error: cannot create synthetic history in a new directory\n')


if __name__ == '__main__':
    main()
