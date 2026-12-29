#!/usr/bin/env python3
"""Build a private, offline audit of the verified clients in a pinned scope ledger."""

import argparse
import json
import subprocess
from pathlib import Path

from tokenforge_lib.metadata_claims import (
    MICROSOFT_TABLE, microsoft_apps, read_approved_configuration, read_configuration,
)
from tokenforge_lib.observed_audit import build_audit, read_consent
from tokenforge_offline_catalog import OfflineCatalog


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, default=Path('.'))
    parser.add_argument('--catalog-commit', required=True)
    parser.add_argument('--microsoft-first-party-table', type=Path)
    parser.add_argument('--microsoft-table-sha256')
    parser.add_argument('--approved-grant-audit', type=Path,
                        help='Local operator-approved, minimized schema v2 audit from one tenant')
    parser.add_argument('--include-grant-only-pairs', action='store_true',
                        help='Produce a schema v2 audit including verified pairs with only reviewed grant evidence')
    parser.add_argument('--reviewed-configuration', type=Path,
                        help='Local exact-AppId claim review referencing hash-pinned captures')
    parser.add_argument('--reviewed-configuration-sha256')
    parser.add_argument('--approved-configuration-readback', type=Path,
                        help='Local approved minimized registration or service-principal readback')
    parser.add_argument('--approved-configuration-readback-sha256')
    args = parser.parse_args()
    if bool(args.microsoft_first_party_table) != bool(args.microsoft_table_sha256):
        parser.error('Supply the Microsoft Learn capture and its independently recorded SHA-256 together')
    if bool(args.reviewed_configuration) != bool(args.reviewed_configuration_sha256):
        parser.error('Supply the reviewed configuration manifest and its independently recorded SHA-256 together')
    if bool(args.approved_configuration_readback) != bool(args.approved_configuration_readback_sha256):
        parser.error('Supply the approved configuration readback and its independently recorded SHA-256 together')
    try:
        catalog = OfflineCatalog(args.catalog_repo, args.catalog_commit)
        apps = {}
        source = None
        if args.microsoft_first_party_table:
            apps = microsoft_apps(args.microsoft_first_party_table, args.microsoft_table_sha256)
            source = {'kind': 'microsoftFirstPartyTable', 'url': MICROSOFT_TABLE,
                      'sha256': args.microsoft_table_sha256}
        consent, consent_source = read_consent(args.approved_grant_audit) if args.approved_grant_audit else ((), None)
        configuration, configuration_sources = {}, []
        if args.reviewed_configuration:
            configuration, metadata_source = read_configuration(
                args.reviewed_configuration, args.reviewed_configuration_sha256, args.catalog_commit)
            configuration_sources.append(metadata_source)
        if args.approved_configuration_readback:
            readback, readback_source = read_approved_configuration(args.approved_configuration_readback,
                args.approved_configuration_readback_sha256, args.catalog_commit)
            configuration_sources.append(readback_source)
            for app_id, claims in readback.items():
                configuration.setdefault(app_id, []).extend(claims)
        report = build_audit(catalog, apps, source, consent, consent_source, configuration, configuration_sources,
                             include_grant_only_pairs=args.include_grant_only_pairs)
        print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f'error: {exc}\n')


if __name__ == '__main__':
    main()
