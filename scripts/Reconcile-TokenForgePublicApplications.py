#!/usr/bin/env python3
"""Offline historical-union adapter. Never collect, authenticate, or publish."""
import argparse
import json
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from tokenforge_lib.catalog_reconciliation import reconcile


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input-root', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--native', type=Path, required=True)
    p.add_argument('--pwsh', type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(reconcile(a.input_root, a.output, a.native, a.pwsh), indent=2))


if __name__ == '__main__':
    main()
