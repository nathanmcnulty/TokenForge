"""Build exact pair histories with per-round evidence and scope references."""

from collections import defaultdict
from pathlib import Path

from tokenforge_lib import observed_audit
from tokenforge_offline_catalog import app_id_is_canonical, canonical, decode, utc_timestamp
from tokenforge_lib.refresh_coverage import KINDS, published_grants
from tokenforge_lib.refresh_rounds import grant_captures, pinned_round, require_adjacent
from tokenforge_lib.refresh_scope_queues import TOKEN_ONLY_FILTER
from tokenforge_lib.review_files import (
    MAX_FILE, ReviewInputError, file_bytes, plain_date, validate_header,
)
from tokenforge_lib.review_rounds import AuditVerifier

MAX_TIMELINE_PAIRS = 50


def queue_pairs(args):
    path, pin = args.pair_queue
    packet = decode(file_bytes(Path(path), MAX_FILE, pin))
    common = {'baseline', 'current', 'reviewQueue', 'meaning'}
    freshness = isinstance(packet, dict) and packet.get('format') == 'TokenForgeCatalogTokenFreshness'
    if freshness:
        filter_keys = {'reviewFilter'} if 'reviewFilter' in packet else set()
        validate_header(packet, 'TokenForgeCatalogTokenFreshness', common | {
            'asOf', 'staleAfterDays', 'statusChanges', 'matchingReviewItems', 'reviewLimit',
        } | filter_keys)
        if filter_keys and packet['reviewFilter'] != TOKEN_ONLY_FILTER:
            raise ReviewInputError('The saved freshness queue has an invalid review filter')
        matching, limit = packet['matchingReviewItems'], packet['reviewLimit']
        stale_days = packet['staleAfterDays']
        if type(stale_days) is not int or not 1 <= stale_days <= 3650:
            raise ReviewInputError('The saved freshness queue has an invalid stale threshold')
        source = 'tokenObservation'
    else:
        validate_header(packet, 'TokenForgeCatalogScopeGaps', common | {'scopeSupportChanges', 'queueSelection'})
        selection = packet['queueSelection']
        total, matching, limit = (selection[key] for key in ('totalPairs', 'matchingPairs', 'limit'))
        source = selection['source']
        if type(total) is not int or type(matching) is not int or total < matching or source not in (None, *KINDS):
            raise ReviewInputError('The saved scope-gap queue has inconsistent pair totals or selection')
    if (packet['baseline']['bundleSha256'] != args.baseline_sha256
            or packet['current']['bundleSha256'] != args.review_bundle_sha256):
        raise ReviewInputError('The saved queue belongs to different review rounds')
    rows = packet['reviewQueue']
    if (not isinstance(rows, list) or type(matching) is not int or matching < 0
            or (limit is not None and (type(limit) is not int or limit < 1))
            or len(rows) != (matching if limit is None else min(limit, matching))):
        raise ReviewInputError('The saved queue has inconsistent counts or selection')
    ranked = {}
    for row in rows:
        pair = row['appId'], row['resourceId']
        if not all(map(app_id_is_canonical, pair)):
            raise ReviewInputError('The saved queue contains an invalid app or resource ID')
        ranked[pair] = None
    if not freshness and len(ranked) != len(rows):
        raise ReviewInputError('The saved scope-gap queue contains a duplicate pair')
    pairs = list(ranked)[args.queue_offset:args.queue_offset + args.queue_limit]
    next_offset = args.queue_offset + len(pairs)
    metadata = {
        'sha256': pin, 'baselineBundleSha256': args.baseline_sha256, 'currentBundleSha256': args.review_bundle_sha256,
        'source': source, 'matchingPairs': matching, 'materializedPairs': len(ranked),
        'offset': args.queue_offset, 'limit': args.queue_limit,
        'nextOffset': next_offset if next_offset < len(ranked) else None,
    }
    if freshness:
        metadata.update(sourceFormat=packet['format'], asOf=plain_date(packet['asOf']).isoformat(),
                        staleAfterDays=stale_days, matchingScopeRows=matching,
                        materializedScopeRows=len(rows),
                        matchingPairs=len(ranked) if len(rows) == matching else None)
        if filter_keys:
            metadata['reviewFilter'] = packet['reviewFilter']
    return pairs, metadata


def pair_timeline(args):
    if args.pair_queue:
        requested, queue = queue_pairs(args)
    else:
        requested = [tuple(pair) for pair in args.pair] if args.pair else [(args.app_id, args.resource_id)]
        queue = None
    events = {pair: {} for pair in requested}
    windows = {pair: {} for pair in events}
    catalog_pins = {}
    audit_verifier = AuditVerifier()
    declarations = {pair: {} for pair in events}
    pair_grants = {}

    def add(pair, kind, row, round_name, sources):
        observed_at = utc_timestamp(row['ObservedAt']) + 'Z'
        evidence = {key: value for key, value in row.items() if key != 'ObservedAt'}
        identity = observed_at, kind, canonical(evidence)
        event = events[pair].setdefault(identity, {'kind': kind, 'observedAt': observed_at,
                                                  'evidence': evidence, 'rounds': {}})
        event['rounds'][round_name] = sources

    intermediate = [(f'intermediate-{index}', Path(path), pin)
                    for index, (path, pin) in enumerate(args.via_round, start=1)]
    inputs = [('baseline', args.baseline, args.baseline_sha256), *intermediate,
              ('current', args.review_bundle, args.review_bundle_sha256)]
    if len({pin for _, _, pin in inputs}) != len(inputs):
        raise ReviewInputError('Each timeline round must have a distinct bundle pin')
    previous, previous_pin = None, None
    for name, path, pin in inputs:
        catalog, receipt, audit, _, plan = pinned_round(args.catalog_repo, path, pin, catalog_pins, audit_verifier)
        if previous is not None:
            # A review-only bundle can sit between two prepared rounds. It must
            # retain the exact plan and audit, and explicitly link the prior bundle.
            review_only = (receipt['previousBundleSha256'] == previous_pin and receipt['decisionSha256'] is not None
                           and all(receipt['files'][key] == previous['files'][key]
                                   for key in ('plan.json', 'audit.json', 'baseline.json')))
            if not review_only:
                require_adjacent(previous, receipt, previous_pin)
        previous, previous_pin = receipt, pin
        verified = set(audit['catalog']['verifiedIds'])
        captures = grant_captures(path, plan, receipt['files'])
        for pair, by_round in windows.items():
            by_round[name] = {'bundleSha256': pin, 'catalogCommit': receipt['catalogCommit'], 'asOf': plan['asOf'],
                              'clientVerified': pair[0] in verified, 'resourceVerified': pair[1] in verified,
                              'grantCaptureCount': len(captures)}
        active = {pair for pair in events if pair[0] in verified and pair[1] in verified}
        if args.scope_evidence and active:
            if catalog.commit not in pair_grants:
                clients = catalog.partition(True)['Applications']
                by_pair = {pair: [] for pair in events if pair[0] in clients}
                for app in sorted({app for app, _ in events} & clients.keys()):
                    attrs = clients[app].get('Records', {}).get('Discovery///', {}).get('Attributes', {})
                    for grant, location, label in published_grants(attrs):
                        pair = app, grant['ResourceId']
                        if pair in by_pair:
                            scopes = grant['Scopes']
                            by_pair[pair].append({'location': location, 'evidence': label,
                                                  'scopes': None if scopes is None else sorted(set(scopes))})
                pair_grants[catalog.commit] = by_pair
            for pair in active:
                for row in pair_grants[catalog.commit][pair]:
                    declaration = declarations[pair].setdefault(canonical(row), {**row, 'rounds': {}})
                    declaration['rounds'][name] = receipt['files']['snapshot/applications.json']
        source_hashes = {entry['path']: entry['sha256'] for entry in audit['scopeSources']}
        for row in audit['pairs']:
            pair = row['AppId'], row['ResourceId']
            if pair not in active:
                continue
            for token in row['tokenScopeObservations']:
                location = token.get('SourcePath')
                if location not in source_hashes:
                    raise ReviewInputError('A token observation is missing its pinned scope export')
                observation = {'ObservedAt': token['ObservedAt'], 'Scopes': sorted(token['Scopes']),
                               'SignatureValidated': token['SignatureValidated']}
                add(pair, 'tokenObservation', observation, name, [{'path': location, 'sha256': source_hashes[location]}])
        # Filter before combining to avoid accumulating observations for other pairs.
        pair_captures = [([row for row in rows if (row['ClientAppId'], row['ResourceAppId']) in active], source)
                         for rows, source in captures]
        for pair, event, sources in observed_audit.grant_evidence(pair_captures):
            add(pair, 'directoryGrantEvent', event, name, sources)

    def result_for(pair):
        by_round = windows[pair]
        pair_events = events[pair]
        result = {
            'format': 'TokenForgeCatalogPairTimeline', 'schemaVersion': 1, 'appId': pair[0], 'resourceId': pair[1],
            'baseline': by_round['baseline'], 'current': by_round['current'],
            'events': [pair_events[key] for key in sorted(pair_events)],
            'meaning': 'Dated observations from the supplied rounds only. A missing or expired observation does not '
                       'establish removal. Token observations do not establish consent or current access.',
        }
        if intermediate:
            result['intermediateRounds'] = [{'roundId': name, **by_round[name]} for name, _, _ in intermediate]
        if args.scope_evidence:
            declared = declarations[pair]
            result.update(pair_scope_evidence(result['events'], [declared[key] for key in sorted(declared)]))
        return result

    results = {pair: result_for(pair) for pair in events}
    if args.pair or queue is not None:
        batch = {'format': 'TokenForgeCatalogPairReportBatch', 'schemaVersion': 1,
                 'results': [results[pair] for pair in requested]}
        if queue is not None:
            batch['queue'] = queue
        return batch
    return results[requested[0]]


def pair_scope_evidence(events, declarations):
    roles = ('declarationRows', 'tokenEvents', 'signatureValidatedTokenEvents',
             'grantBeforeEvents', 'grantAfterEvents', 'grantAddedEvents', 'grantRemovedEvents')
    by_scope = defaultdict(lambda: {role: [] for role in roles})

    def add(role, values, index):
        for scope in values or ():
            by_scope[scope][role].append(index)

    for index, declaration in enumerate(declarations):
        add('declarationRows', declaration['scopes'], index)
    for index, event in enumerate(events):
        evidence = event['evidence']
        if event['kind'] == 'tokenObservation':
            add('tokenEvents', evidence['Scopes'], index)
            if evidence['SignatureValidated']:
                add('signatureValidatedTokenEvents', evidence['Scopes'], index)
        else:
            for field, role in (('ScopesBefore', 'grantBeforeEvents'), ('ScopesAfter', 'grantAfterEvents'),
                                ('AddedScopes', 'grantAddedEvents'), ('RemovedScopes', 'grantRemovedEvents')):
                add(role, evidence[field], index)
    return {
        'format': 'TokenForgeCatalogPairScopeEvidence',
        'declarations': declarations,
        'scopes': [{'scope': scope, **references} for scope, references in sorted(by_scope.items())],
        'meaning': 'Historical evidence from the supplied rounds only. Scope names are case-sensitive. '
                   'A missing reference is no supplied evidence for that role. An empty scope set is explicit, '
                   'whereas null is unknown. Roles do not establish effective access or current consent.',
    }
