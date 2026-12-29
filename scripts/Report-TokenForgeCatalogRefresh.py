#!/usr/bin/env python3
"""Report coverage from pinned offline catalog review evidence."""

import argparse
import subprocess
from pathlib import Path

from tokenforge_lib import metadata_claims
from tokenforge_offline_catalog import app_id_is_canonical, decode
from tokenforge_lib.refresh_coverage import KINDS
from tokenforge_lib.refresh_metadata import (
    METADATA_BASES, METADATA_STATUSES, metadata_changes, metadata_coverage,
)
from tokenforge_lib.refresh_report import batch_exact_views, exact_view, report, review_summary
from tokenforge_lib.refresh_timeline import MAX_TIMELINE_PAIRS, pair_timeline
from tokenforge_lib.review_files import MAX_FILE, ReviewInputError, encoded, file_bytes, validate_header

MAX_SAVED_LOOKUPS = 25


def canonical_id(value):
    value = value.lower()
    if not app_id_is_canonical(value):
        raise argparse.ArgumentTypeError('Use a hyphenated nonzero AppId')
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, default=Path('.'))
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--baseline-sha256')
    parser.add_argument('--review-bundle', type=Path)
    parser.add_argument('--review-bundle-sha256')
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--candidate-sha256')
    parser.add_argument('--previous-candidate', type=Path)
    parser.add_argument('--previous-candidate-sha256')
    parser.add_argument('--rebase', action='store_true', help='Verify a candidate carried onto a new public catalog')
    parser.add_argument('--saved-report', type=Path, help='Read a saved full packet without rebuilding it')
    parser.add_argument('--saved-report-sha256', help='Independent SHA-256 of the saved full packet')
    views = parser.add_mutually_exclusive_group()
    views.add_argument('--summary', action='store_true', help='Show coverage, change counts and action counts')
    views.add_argument('--app-id', type=canonical_id, help='Show one verified client and its evidence')
    views.add_argument('--lookup', action='append', nargs='+', type=canonical_id, metavar='ID',
                       help=f'Repeat APP_ID [RESOURCE_ID] up to {MAX_SAVED_LOOKUPS} times on a pinned saved report')
    views.add_argument('--sources', action='store_true', help='Attribute scope and configuration coverage to individual sources')
    views.add_argument('--scope-gaps', action='store_true',
                       help='Rank exact pairs by scopes with only one supplied evidence category')
    views.add_argument('--token-freshness', action='store_true',
                       help='Review stale, future-dated, or missing token observations by exact pair and scope')
    views.add_argument('--token-provenance', action='store_true',
                       help='Verify audit token rows against the complete pinned public scope exports')
    views.add_argument('--grant-provenance', action='store_true',
                       help='Verify audit grant rows against the retained captures and pinned token cohort')
    views.add_argument('--metadata-coverage', action='store_true',
                       help='Show metadata coverage across verified apps from one pinned review bundle')
    views.add_argument('--metadata-changes', action='store_true',
                       help='Compare verified app metadata across two adjacent pinned review bundles')
    parser.add_argument('--metadata-field', choices=metadata_claims.FIELDS, help='Select one metadata field')
    parser.add_argument('--metadata-status', choices=METADATA_STATUSES, help='Filter the selected field by status')
    parser.add_argument('--metadata-basis', choices=METADATA_BASES, help='Filter by per-app metadata basis')
    parser.add_argument('--metadata-offset', type=int, help='Skip this many matching AppIds (default 0)')
    parser.add_argument('--metadata-limit', type=int, help='Return up to this many AppIds (default 50, 0 for all)')
    parser.add_argument('--token-freshness-days', type=int, help='Use this stale threshold in days instead of the current plan')
    parser.add_argument('--token-freshness-limit', type=int, help='Return up to this many review items (default 50, 0 for all)')
    parser.add_argument('--token-freshness-token-only', action='store_true',
                        help='Queue only stale or future-dated scopes supported solely by current token observations')
    parser.add_argument('--scope-gap-limit', type=int, help='Return up to this many queued pairs (default 50, 0 for all)')
    parser.add_argument('--scope-gap-source', choices=KINDS, help='Rank single-category scopes from this source category')
    pair_views = parser.add_mutually_exclusive_group()
    pair_views.add_argument('--timeline', action='store_true', help='Show dated token and grant observations for one exact pair')
    pair_views.add_argument('--scope-evidence', action='store_true',
                            help='Compare declared, token-observed and grant-audit scopes for one exact pair')
    parser.add_argument('--pair', action='append', nargs=2, metavar=('APP_ID', 'RESOURCE_ID'), type=canonical_id,
                        help=f'Repeat for up to {MAX_TIMELINE_PAIRS} pairs in a timeline or scope evidence report')
    parser.add_argument('--pair-queue', nargs=2, metavar=('PATH', 'SHA256'),
                        help='Read exact pair selectors from a saved, pinned scope-gap or token freshness queue')
    parser.add_argument('--queue-offset', type=int, help='Skip this many pairs from the saved queue (default 0)')
    parser.add_argument('--queue-limit', type=int,
                        help=f'Read up to this many pairs from the saved queue (default {MAX_TIMELINE_PAIRS})')
    parser.add_argument('--via-round', action='append', nargs=2, default=[], metavar=('PATH', 'SHA256'),
                        help='Include an intermediate pinned timeline round in chronological order, repeatable')
    parser.add_argument('--resource-id', type=canonical_id, help='Restrict pair evidence to this exact resource')
    args = parser.parse_args()
    round_options = ('baseline', 'review_bundle', 'candidate', 'previous_candidate')
    for name in (*round_options, 'saved_report'):
        if bool(getattr(args, name)) != bool(getattr(args, name + '_sha256')):
            parser.error(f'Supply a path and its SHA-256 for --{name.replace("_", "-")}')
    if args.saved_report and any(getattr(args, name) for name in round_options):
        parser.error('Use a saved report or the original round inputs')
    if args.lookup and (not args.saved_report or args.resource_id or len(args.lookup) > MAX_SAVED_LOOKUPS
                        or any(len(selector) > 2 for selector in args.lookup)):
        parser.error(f'Use up to {MAX_SAVED_LOOKUPS} --lookup APP_ID [RESOURCE_ID] selectors with a pinned saved report')
    if args.rebase and not (args.candidate and args.previous_candidate):
        parser.error('Use --rebase with a pinned current and previous candidate')
    if (args.sources or args.scope_gaps or args.token_freshness or args.token_provenance or args.grant_provenance) and (
            args.saved_report or args.candidate or args.previous_candidate):
        parser.error('Use source, scope gap, freshness, and provenance views with the two pinned input rounds')
    if (args.token_freshness_days is not None or args.token_freshness_limit is not None
            or args.token_freshness_token_only) and not args.token_freshness:
        parser.error('Use token freshness options with --token-freshness')
    if args.token_freshness_days is not None and not 1 <= args.token_freshness_days <= 3650:
        parser.error('--token-freshness-days must be from 1 to 3650')
    if args.token_freshness_limit is not None and args.token_freshness_limit < 0:
        parser.error('--token-freshness-limit must be zero or positive')
    if (args.scope_gap_limit is not None or args.scope_gap_source) and not args.scope_gaps:
        parser.error('Use scope gap options with --scope-gaps')
    if args.scope_gap_limit is not None and args.scope_gap_limit < 0:
        parser.error('--scope-gap-limit must be zero or positive')
    pair_view = args.timeline or args.scope_evidence
    if args.pair and (not pair_view or args.app_id or args.resource_id or len(args.pair) > MAX_TIMELINE_PAIRS):
        parser.error(f'Use up to {MAX_TIMELINE_PAIRS} --pair arguments with --timeline or --scope-evidence '
                     'without exact app and resource options')
    if args.pair_queue and (not pair_view or args.pair or args.app_id or args.resource_id):
        parser.error('Use --pair-queue with --timeline or --scope-evidence without other pair selectors')
    if (args.queue_offset is not None or args.queue_limit is not None) and not args.pair_queue:
        parser.error('Use --queue-offset and --queue-limit with --pair-queue')
    if args.queue_offset is not None and args.queue_offset < 0:
        parser.error('--queue-offset must be zero or positive')
    if args.queue_limit is not None and not 1 <= args.queue_limit <= MAX_TIMELINE_PAIRS:
        parser.error(f'--queue-limit must be from 1 to {MAX_TIMELINE_PAIRS}')
    args.queue_offset = args.queue_offset if args.queue_offset is not None else 0
    args.queue_limit = args.queue_limit if args.queue_limit is not None else MAX_TIMELINE_PAIRS
    if pair_view and (not (args.pair or args.pair_queue or args.resource_id and args.app_id)
                      or args.saved_report or args.candidate or args.previous_candidate or args.summary
                      or args.sources or args.scope_gaps or args.token_freshness
                      or args.token_provenance or args.grant_provenance or args.metadata_coverage
                      or args.metadata_changes):
        parser.error('Use --timeline or --scope-evidence with pinned rounds and exact pair selectors')
    if args.via_round and not pair_view:
        parser.error('Use --via-round with --timeline or --scope-evidence')
    if args.metadata_coverage:
        if not args.review_bundle or (
                args.baseline or args.saved_report or args.candidate or args.previous_candidate):
            parser.error('Use --metadata-coverage with one pinned --review-bundle')
        if args.metadata_status and not args.metadata_field:
            parser.error('Supply --metadata-field with --metadata-status')
    elif args.metadata_changes:
        if not (args.baseline and args.review_bundle) or args.candidate or args.previous_candidate or args.saved_report:
            parser.error('Use --metadata-changes with two adjacent pinned review bundles')
        if args.metadata_status or args.metadata_basis:
            parser.error('Use --metadata-status and --metadata-basis with --metadata-coverage')
    elif any(getattr(args, 'metadata_' + name) is not None
             for name in ('field', 'status', 'basis', 'offset', 'limit')):
        parser.error('Use metadata filters and paging options with --metadata-coverage or --metadata-changes')
    if (args.metadata_coverage or args.metadata_changes) and any(
            value is not None and value < 0 for value in (args.metadata_offset, args.metadata_limit)):
        parser.error('Metadata offset and limit must be zero or positive')
    if not (args.metadata_coverage or args.saved_report or args.baseline and args.review_bundle):
        parser.error('Supply both pinned review rounds or a pinned saved report')
    if args.saved_report and not (args.summary or args.app_id or args.lookup):
        parser.error('Choose --summary, --app-id or --lookup for a saved report')
    if args.resource_id and not args.app_id:
        parser.error('Supply --app-id with --resource-id')
    try:
        if pair_view:
            print(encoded(pair_timeline(args)).decode('utf-8'), end='')
            return
        if args.metadata_coverage:
            packet = metadata_coverage(args)
        elif args.metadata_changes:
            packet = metadata_changes(args)
        elif args.saved_report:
            raw = file_bytes(args.saved_report, MAX_FILE, args.saved_report_sha256)
            packet = decode(raw)
            validate_header(packet, 'TokenForgeCatalogRefreshReport',
                                   {'asOf', 'baseline', 'current', 'delta', 'apps', 'pairs', 'review', 'scopeMeaning'})
        else:
            packet = report(args)
        if args.summary:
            packet = review_summary(packet)
        elif args.app_id:
            packet = exact_view(packet, args.app_id, args.resource_id)
        elif args.lookup:
            packet = batch_exact_views(packet, args.lookup)
        print(encoded(packet).decode('utf-8'), end='')
    except ReviewInputError as exc:
        parser.exit(1, f'error: {exc}\n')
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError):
        parser.exit(1, 'error: refresh inputs failed verification\n')


if __name__ == '__main__':
    main()
