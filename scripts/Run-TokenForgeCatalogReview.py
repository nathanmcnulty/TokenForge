#!/usr/bin/env python3
"""Prepare, verify and review immutable, private TokenForge evidence rounds."""

import argparse
import subprocess
from pathlib import Path

from tokenforge_lib import metadata_claims
from tokenforge_lib.audience_receipts import previous_review
from tokenforge_lib.catalog_pack import chain_catalog
from tokenforge_offline_catalog import app_id_is_canonical, decode
from tokenforge_lib.review_cases import CASE_REASONS, CASE_STATES, eligible_audience_claims
from tokenforge_lib.review_chain import replay_chain
from tokenforge_lib.review_export import export_chain, export_directory, read_chain_manifest
from tokenforge_lib.review_files import (
    MAX_RECEIPT, ReviewInputError, encoded, file_bytes, output_transaction, plain_date,
)
from tokenforge_lib.review_plan import draft_plan
from tokenforge_lib.review_reports import report_chain, verify_chain_report
from tokenforge_lib.review_rounds import draft_decisions, prepare, replay_bundle, review, verify_bundle

MAX_CASE_LOOKUPS = 25
MAX_DRAFT_DECISIONS = 25


def browse(args, receipt, cases):
    result = {'catalogCommit': receipt['catalogCommit'], 'bundleSha256': args.bundle_sha256}
    if args.case_id:
        if len(args.case_id) == 1:
            case_id = args.case_id[0]
            result['case'] = next((row for row in cases if row['caseId'] == case_id), None)
        else:
            by_id = {row['caseId']: row for row in cases}
            result['cases'] = [by_id.get(case_id) for case_id in args.case_id]
        return result
    filtered = [row for row in cases if
                (row['state'] == args.state if args.state else row['state'] not in ('cleared', 'outsideCurrentCohort'))
                and (args.reason is None or row['reason'] == args.reason)
                and (args.field is None or row['field'] == args.field)]
    eligible = {}
    if args.actionable:
        plan = decode(file_bytes(args.bundle / 'plan.json', MAX_RECEIPT, receipt['files']['plan.json']))
        as_of = plain_date(plan['asOf'])
        dates = {}
        if args.previous_candidate:
            _, prior = previous_review(args.previous_candidate, args.previous_candidate_sha256, receipt)
            dates = {app: plain_date(entry['reviewedValue']['source']['evidenceDate']) for app, entry in prior.items()}
        eligible = {row['caseId']: sorted(eligible_audience_claims(row, as_of, dates.get(row['appId'])))
                    for row in filtered}
        filtered = [row for row in filtered if eligible[row['caseId']]]
    page = filtered[args.offset:args.offset + args.limit]
    result.update(count=len(filtered), offset=args.offset,
                  nextOffset=args.offset + len(page) if args.offset + len(page) < len(filtered) else None,
                  cases=[{'caseId': row['caseId'], 'evidenceSha256': row['evidenceSha256'],
                          'state': row['state'], 'reason': row['reason'],
                          'latestObservationDate': row['latestObservationDate'],
                          'claimCount': len(row['metadata']['claims']),
                          **({'eligibleClaimSha256': eligible[row['caseId']]} if args.actionable else {})} for row in page])
    return result


def add_chain_inputs(parser):
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--round', action='append', nargs=2, metavar=('PATH', 'SHA256'),
                        help='Supply each pinned round in order, including review-only rounds')
    inputs.add_argument('--chain-manifest', type=Path, metavar='PATH',
                        help='Read the ordered round paths and pins from a local manifest')
    parser.add_argument('--chain-manifest-sha256', metavar='SHA256', help='Independent pin for the manifest bytes')


def add_chain_catalog_inputs(parser):
    add_chain_inputs(parser)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--catalog-repo', type=Path, help='Use a local catalog repository (default: current directory)')
    source.add_argument('--catalog-pack', type=Path, metavar='PATH', help='Import a pinned offline catalog object pack')
    parser.add_argument('--catalog-pack-sha256', metavar='SHA256', help='Independent pin for the catalog pack bytes')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    draft = commands.add_parser('draft-plan', allow_abbrev=False,
                                help='Verify explicit local input pins and print a review plan')
    draft.add_argument('--catalog-commit', required=True, help='Full locally available catalog commit ID')
    draft.add_argument('--catalog-repo', type=Path, default=Path('.'), help='Local Git repository (default: current directory)')
    draft.add_argument('--input-dir', type=Path, default=Path('.'), help='Directory of named inputs (default: current directory)')
    draft.add_argument('--as-of', required=True, metavar='YYYY-MM-DD')
    draft.add_argument('--stale-after-days', type=int, default=365, help='Stale threshold in days (default: 365)')
    for flag, help_text in (
            ('microsoft-table', 'Pinned Microsoft Learn table'),
            ('reviewed-configuration', 'Pinned reviewed configuration manifest'),
            ('approved-configuration-readback', 'Pinned approved configuration readback'),
            ('approved-grant-audit', 'Pinned approved grant audit (repeatable)')):
        draft.add_argument(f'--{flag}', action='append', nargs=2, metavar=('FILE', 'SHA256'),
                           default=[], help=help_text)
    draft.add_argument('--same-tenant', action='store_true', help='Attest that all supplied grant audits are from one tenant')
    draft.add_argument('--include-grant-only-pairs', action='store_true')
    start = commands.add_parser('prepare', help='Create a new private catalog review round')
    start.add_argument('--catalog-repo', type=Path, default=Path('.'))
    start.add_argument('--plan', type=Path, required=True)
    start.add_argument('--plan-sha256', required=True)
    start.add_argument('--output', type=Path, required=True)
    baseline = start.add_mutually_exclusive_group(required=True)
    baseline.add_argument('--baseline', type=Path)
    baseline.add_argument('--previous', type=Path)
    for name in ('baseline', 'previous'):
        start.add_argument(f'--{name}-sha256')
    chain = commands.add_parser('replay-chain', help='Replay audits and review decisions across a complete pinned history')
    report = commands.add_parser('report-chain', help='Write a private report bundle from a fully verified chain')
    for target in (chain, report):
        add_chain_catalog_inputs(target)
        target.add_argument('--metadata-field', choices=metadata_claims.FIELDS, help='Limit metadata history to one field')
    report.add_argument('--metadata-app', metavar='APP_ID', help='Include the exact verified metadata history of an app')
    report.add_argument('--output', type=Path, required=True)
    verify_report = commands.add_parser('verify-chain-report', help='Verify a report bundle against its manifest pin')
    verify_report.add_argument('--report-directory', type=Path, required=True, metavar='DIR')
    verify_report.add_argument('--manifest-sha256', required=True, metavar='SHA256')
    mode = chain.add_mutually_exclusive_group()
    mode.add_argument('--case-progress', action='store_true',
                      help='Report case movement and ranked unresolved evidence after full replay')
    mode.add_argument('--case-history', action='append', metavar='CASE_ID',
                      help=f'Report exact private case histories after full replay (up to {MAX_CASE_LOOKUPS})')
    mode.add_argument('--metadata-app', metavar='APP_ID', help='Report the exact verified metadata history of an app')
    mode.add_argument('--review-metrics', action='store_true', help='Report aggregate metrics after full local replay')
    export = commands.add_parser('export-chain', help='Pack a fully replayed chain into a new private directory')
    add_chain_inputs(export)
    export.add_argument('--catalog-repo', type=Path, default=Path('.'))
    export.add_argument('--output', type=Path, required=True)
    export.add_argument('--include-catalog', action='store_true', help='Include a pinned offline catalog object pack')
    for command, help_text in (('verify', 'Verify a private bundle from an independent manifest pin'),
                               ('replay', 'Reproduce the audit from a pinned bundle and local catalog'),
                               ('cases', 'Browse paged cases or read exact cases with their evidence'),
                               ('draft-decisions', 'Draft explicit decisions for a verified private bundle'),
                               ('review', 'Apply pinned decisions into a new immutable bundle')):
        target = commands.add_parser(command, help=help_text)
        target.add_argument('--bundle', type=Path, required=True)
        target.add_argument('--bundle-sha256', required=True)
        if command == 'replay':
            target.add_argument('--catalog-repo', type=Path, default=Path('.'))
        elif command == 'draft-decisions':
            target.add_argument('--decided-on', required=True, metavar='YYYY-MM-DD')
            target.add_argument('--decision', action='append', nargs=3, required=True,
                                metavar=('CASE_ID', 'STATE', 'REASON'),
                                help=f'Supply an explicit decision, repeatable up to {MAX_DRAFT_DECISIONS} times')
        elif command == 'review':
            target.add_argument('--decisions', type=Path, required=True)
            target.add_argument('--decisions-sha256', required=True)
            target.add_argument('--output', type=Path, required=True)
        elif command == 'cases':
            target.add_argument('--case-id', action='append',
                                help=f'Look up an exact case ID, repeatable up to {MAX_CASE_LOOKUPS} times')
            target.add_argument('--state', choices=sorted(CASE_STATES))
            target.add_argument('--reason', choices=CASE_REASONS)
            target.add_argument('--actionable', action='store_true', help='List audience cases with an eligible dated readback')
            target.add_argument('--previous-candidate', type=Path, help='Exclude decisions already evidenced in this candidate')
            target.add_argument('--previous-candidate-sha256')
            target.add_argument('--field', choices=metadata_claims.FIELDS)
            target.add_argument('--offset', type=int)
            target.add_argument('--limit', type=int)
    args = parser.parse_args()
    chain_parser = {'replay-chain': chain, 'report-chain': report, 'export-chain': export}.get(args.command)
    if args.command in ('replay-chain', 'report-chain'):
        if args.command == 'replay-chain' and args.case_history is not None:
            if len(args.case_history) > MAX_CASE_LOOKUPS:
                chain.error(f'Supply 1 to {MAX_CASE_LOOKUPS} --case-history values')
            for case_id in args.case_history:
                app, _, field = case_id.partition('/')
                if not app_id_is_canonical(app) or field not in metadata_claims.FIELDS:
                    chain.error('--case-history requires canonical AppId/Field case IDs')
        if args.command == 'replay-chain' and args.review_metrics and args.metadata_field is not None:
            chain.error('--review-metrics is incompatible with --metadata-field')
        if (args.catalog_pack is None) != (args.catalog_pack_sha256 is None):
            chain_parser.error('Supply --catalog-pack with --catalog-pack-sha256')
        if args.metadata_app is not None and not app_id_is_canonical(args.metadata_app):
            chain_parser.error('--metadata-app requires a canonical nonzero AppId')
        if args.metadata_field is not None and args.metadata_app is None:
            chain_parser.error('--metadata-field requires --metadata-app')
    if chain_parser is not None and (args.chain_manifest is None) != (args.chain_manifest_sha256 is None):
        chain_parser.error('Supply --chain-manifest with --chain-manifest-sha256')
    if args.command == 'draft-decisions' and len(args.decision) > MAX_DRAFT_DECISIONS:
        parser.error(f'Supply 1 to {MAX_DRAFT_DECISIONS} --decision values')
    if args.command == 'prepare':
        for name in ('baseline', 'previous'):
            if bool(getattr(args, name)) != bool(getattr(args, name + '_sha256')):
                parser.error(f'Supply --{name} with --{name}-sha256')
    if args.command == 'cases':
        if args.case_id == ['']:
            args.case_id = None
        if args.case_id and len(args.case_id) > 1:
            if len(args.case_id) > MAX_CASE_LOOKUPS or '' in args.case_id:
                parser.error(f'Supply 1 to {MAX_CASE_LOOKUPS} non-empty --case-id values')
            if args.offset is not None or args.limit is not None:
                parser.error('Batch --case-id lookups do not accept pagination')
            if args.previous_candidate is not None or args.previous_candidate_sha256 is not None:
                parser.error('Batch --case-id lookups do not accept previous candidate options')
        args.offset = 0 if args.offset is None else args.offset
        args.limit = 25 if args.limit is None else args.limit
        if not 1 <= args.limit <= 100 or args.offset < 0:
            parser.error('Use a limit from 1 to 100 and a non-negative offset')
        if (bool(args.previous_candidate) != bool(args.previous_candidate_sha256)
                or (args.previous_candidate and not args.actionable)):
            parser.error('Use --actionable with both previous candidate options')
        if args.case_id and (args.state or args.reason or args.field or args.actionable
                             or args.offset or args.limit != 25):
            parser.error('Use --case-id alone for exact case details')
    try:
        if chain_parser is not None:
            if args.command == 'export-chain' and args.chain_manifest is not None:
                export_directory(args.chain_manifest.parent)
            rounds = args.round if args.round else read_chain_manifest(args.chain_manifest, args.chain_manifest_sha256)
            if args.command == 'export-chain':
                summary = export_chain(args.catalog_repo, rounds, args.output, include_catalog=args.include_catalog)
            elif args.command == 'report-chain':
                summary = report_chain(args, rounds)
            else:
                with chain_catalog(args) as (repo, env):
                    summary = replay_chain(repo, rounds, case_progress=args.case_progress,
                                           case_history=args.case_history,
                                           metadata_app=args.metadata_app, metadata_field=args.metadata_field,
                                           review_metrics=args.review_metrics, git_env=env)
        elif args.command == 'verify-chain-report':
            summary = verify_chain_report(args.report_directory, args.manifest_sha256)
        elif args.command == 'replay':
            summary = replay_bundle(args)
        elif args.command == 'draft-decisions':
            summary = draft_decisions(args)
        elif args.command == 'draft-plan':
            summary = draft_plan(args)
        elif args.command in ('verify', 'cases'):
            receipt, _, cases = verify_bundle(args.bundle, args.bundle_sha256)
            summary = browse(args, receipt, cases) if args.command == 'cases' else {
                'catalogCommit': receipt['catalogCommit'], 'bundleSha256': args.bundle_sha256,
                'caseCounts': receipt['caseCounts']}
        else:
            handler = prepare if args.command == 'prepare' else review
            summary = output_transaction(args.output, lambda stage: handler(args, stage))
        raw = encoded(summary)
        if args.command == 'draft-decisions' and len(raw) > MAX_RECEIPT:
            raise ReviewInputError('Draft decisions exceed the review file size limit')
        print(raw.decode('utf-8'), end='')
    except ReviewInputError as exc:
        parser.exit(1, f'error: {exc}\n')
    except (AttributeError, KeyError, OSError, RuntimeError, subprocess.TimeoutExpired, TypeError, ValueError):
        parser.exit(1, 'error: review inputs failed validation or output could not be created; inspect pins and output path\n')


if __name__ == '__main__':
    main()
