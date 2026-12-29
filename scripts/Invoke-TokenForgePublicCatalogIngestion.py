#!/usr/bin/env python3
"""Automatically admit bounded public EntraDocs additions as non-verified."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
from tokenforge_lib import catalog_ingestion
from tokenforge_lib.catalog_publication import QualityRefused


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', default='.')
    parser.add_argument('--native', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--baseline-commit')
    parser.add_argument('--observations', type=Path)
    parser.add_argument('--captures', type=Path)
    parser.add_argument('--publish', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    if any(name.startswith('GIT_') and name != 'GIT_PAGER' for name in os.environ):
        parser.exit(1, 'Run ingestion without inherited GIT_ overrides\n')
    try:
        report = catalog_ingestion.run(args)
        print(json.dumps(report, sort_keys=True))
        if report['status'] == 'Incomplete':
            sys.exit(2)
    except QualityRefused as error:
        parser.exit(1, f'{error}\n')
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        parser.exit(1, f'Public catalog ingestion stopped ({type(exc).__name__}); inspect private receipts\n')


if __name__ == '__main__':
    main()
