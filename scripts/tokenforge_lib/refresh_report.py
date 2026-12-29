"""Assemble refresh reports and project their summaries and exact lookups."""

from collections import defaultdict

from tokenforge_lib.audience_receipts import candidate_manifest, previous_review
from tokenforge_lib.audience_review import verify as verify_candidate
from tokenforge_offline_catalog import decode
from tokenforge_lib.refresh_coverage import KINDS, changes, round_coverage
from tokenforge_lib.refresh_provenance import evidence_provenance
from tokenforge_lib.refresh_rounds import require_adjacent
from tokenforge_lib.refresh_scope_queues import scope_gaps, token_freshness
from tokenforge_refresh_sources import compare_sources
from tokenforge_lib.review_cases import eligible_audience_claims
from tokenforge_lib.review_files import MAX_FILE, ReviewInputError, file_bytes, plain_date
from tokenforge_lib.review_rounds import AuditVerifier


def report(args):
    if args.token_provenance or args.grant_provenance:
        return evidence_provenance(args)
    if args.token_freshness:
        return token_freshness(args)
    catalog_pins = {}
    audit_verifier = AuditVerifier()
    selection = (args.app_id, args.resource_id) if args.app_id else None
    old = round_coverage(args.catalog_repo, args.baseline, args.baseline_sha256, attribute_sources=args.sources,
                         catalog_pins=catalog_pins, selection=selection, audit_verifier=audit_verifier)
    new = round_coverage(args.catalog_repo, args.review_bundle, args.review_bundle_sha256, attribute_sources=args.sources,
                         catalog_pins=catalog_pins, previous=old, selection=selection, audit_verifier=audit_verifier)
    require_adjacent(old.receipt, new.receipt, args.baseline_sha256)
    if args.scope_gaps:
        return scope_gaps(old, new, args.baseline_sha256, args.review_bundle_sha256,
                          args.scope_gap_limit if args.scope_gap_limit is not None else 50, args.scope_gap_source)
    if args.sources:
        totals, sources = compare_sources(old.sources, new.sources)
        def scope(coverage, pin):
            return {'bundleSha256': pin, 'catalogCommit': coverage.receipt['catalogCommit'],
                    'verifiedApps': coverage.stats['verifiedApps'],
                    'appsWithoutAnyPairEvidence': coverage.stats['appsWithoutAnyPairEvidence'],
                    'configurationFieldCoverage': coverage.stats['metadataFields'],
                    'directoryGrantInputSupplied': coverage.stats['directoryGrantInputSupplied']}

        return {'format': 'TokenForgeCatalogSourceCoverage', 'schemaVersion': 1, 'asOf': new.plan['asOf'],
                'baseline': scope(old, args.baseline_sha256), 'current': scope(new, args.review_bundle_sha256),
                'categoryTotals': totals, 'sources': sources,
                'meaning': 'Coverage within the pinned evidence inventory. Source overlap does not establish independent '
                           'corroboration, and scope claims do not establish current access.'}
    candidate = None
    if args.candidate:
        candidate = verify_candidate(args, args.candidate, args.candidate_sha256)
        outer = candidate_manifest(args.candidate, args.candidate_sha256)
        raw = file_bytes(args.candidate / 'candidate-diff.json', MAX_FILE,
                                outer['files']['candidate-diff.json'])
        candidate['changes'] = decode(raw)
    as_of = plain_date(new.plan['asOf'])
    dates = {}
    if args.previous_candidate:
        _, prior = previous_review(args.previous_candidate, args.previous_candidate_sha256, new.receipt)
        dates = {app: plain_date(entry['reviewedValue']['source']['evidenceDate']) for app, entry in prior.items()}
    accepted = {row['appId'] for row in candidate['changes'] if row.get('decision') != 'carried'} if candidate else set()
    queue = [{'caseId': row['caseId'], 'state': row['state'], 'reason': row['reason'],
              'evidenceSha256': row['evidenceSha256'],
              'stagedInCandidate': row['field'] == 'SignInAudience' and row['appId'] in accepted,
              'eligibleClaimSha256': sorted(eligible_audience_claims(row, as_of, dates.get(row['appId'])))}
             for row in new.cases if row['state'] not in ('cleared', 'outsideCurrentCohort')]
    return {
        'format': 'TokenForgeCatalogRefreshReport', 'schemaVersion': 1, 'asOf': new.plan['asOf'],
        'baseline': {'bundleSha256': args.baseline_sha256, 'catalogCommit': old.receipt['catalogCommit'],
                     'coverage': old.stats},
        'current': {'bundleSha256': args.review_bundle_sha256, 'catalogCommit': new.receipt['catalogCommit'],
                    'coverage': new.stats},
        'delta': changes(old, new),
        'apps': list(new.apps.values()),
        'pairs': [{'appId': app, 'resourceId': resource, 'sources': sources}
                  for (app, resource), sources in new.pairs.items()],
        'review': {'queue': queue, 'caseCounts': new.receipt['caseCounts'],
                   'comparisonSha256': new.receipt['files']['comparison.json'],
                   'configurationChanges': new.comparison['configurationChanges'], 'candidate': candidate},
        'scopeMeaning': 'Values are a historical union per evidence source. A null scope set is unknown. '
                        'An empty set is explicit evidence without named scopes. Rows do not establish current access.',
    }


def review_summary(packet):
    delta = packet['delta']
    before = packet['baseline']['coverage']
    current = packet['current']['coverage']
    review = packet['review']
    pending = [row for row in review['queue'] if row['eligibleClaimSha256'] and not row['stagedInCandidate']]
    candidate = review['candidate']
    by_source = {}
    for kind in KINDS:
        rows = [entry for pair in delta['pairChanges'] for entry in pair['sources'] if entry['kind'] == kind]
        # Missing or unknown scope lists supply no named values for this comparison.
        values = [(set((entry['before'] or {}).get('scopes') or ()), set((entry['after'] or {}).get('scopes') or ()))
                  for entry in rows]
        by_source[kind] = {
            'beforePairs': before['bySource'][kind]['pairs'], 'currentPairs': current['bySource'][kind]['pairs'],
            'changedPairs': len(rows), 'newlyKnownPairScopes': delta['newlyKnownPairScopesBySource'][kind],
            'newlyListedPairScopeValues': sum(len(new - old) for old, new in values),
            'noLongerListedPairScopeValues': sum(len(old - new) for old, new in values),
        }
    return {
        'format': 'TokenForgeCatalogRefreshSummary', 'schemaVersion': 1, 'asOf': packet['asOf'],
        'baseline': packet['baseline'], 'current': packet['current'], 'scopeMeaning': packet['scopeMeaning'],
        'delta': {'addedVerifiedApps': len(delta['addedVerifiedApps']), 'removedVerifiedApps': len(delta['removedVerifiedApps']),
                  'metadataFieldStatusChanges': len(delta['metadataFieldStatusChanges']),
                  'newlyKnownMetadataFields': delta['newlyKnownMetadataFields'], 'bySource': by_source},
        'review': {'caseCounts': review['caseCounts'], 'actionableCaseCount': len(pending),
                   'comparisonSha256': review['comparisonSha256'],
                   'candidate': {key: value for key, value in candidate.items() if key != 'changes'} if candidate else None},
    }


def exact_view(packet, app_id, resource_id):
    review = packet['review']
    delta = packet['delta']
    app = next((row for row in packet['apps'] if row['appId'] == app_id), None)
    candidate = review['candidate']
    if app is not None and resource_id:
        app = {key: value for key, value in app.items() if key != 'resources'} | {
            'resourcePairCount': len(app['resources']),
        }

    def matches(row):
        return row['appId'] == app_id and (resource_id is None or row['resourceId'] == resource_id)

    return {
        'format': 'TokenForgeCatalogRefreshLookup', 'schemaVersion': 1, 'asOf': packet['asOf'],
        'baselineBundleSha256': packet['baseline']['bundleSha256'],
        'currentBundleSha256': packet['current']['bundleSha256'],
        'catalogCommit': packet['current']['catalogCommit'], 'scopeMeaning': packet['scopeMeaning'],
        'appId': app_id, 'resourceId': resource_id, 'application': app,
        'resourceVerified': (any(row['appId'] == resource_id for row in packet['apps']) if resource_id else None),
        'pairs': [row for row in packet['pairs'] if matches(row)],
        'delta': {'addedToVerified': app_id in delta['addedVerifiedApps'],
                  'removedFromVerified': app_id in delta['removedVerifiedApps'],
                  'metadataFieldStatusChanges': [row for row in delta['metadataFieldStatusChanges'] if row['appId'] == app_id],
                  'pairChanges': [row for row in delta['pairChanges'] if matches(row)]},
        'review': {'queue': [row for row in review['queue'] if row['caseId'].startswith(app_id + '/')],
                   'configurationChanges': {
                       field: [row for row in rows if row['appId'] == app_id]
                       for field, rows in review['configurationChanges'].items()},
                   'candidateCommit': candidate['candidateCommit'] if candidate else None,
                   'candidateBundleSha256': candidate['candidateBundleSha256'] if candidate else None,
                   'candidateChanges': [row for row in candidate['changes'] if row['appId'] == app_id] if candidate else []},
    }


def batch_exact_views(packet, selectors):
    requested = {app_id for app_id, *_ in selectors}
    app_ids = requested | {selector[1] for selector in selectors if len(selector) == 2}
    apps = {}
    for row in packet['apps']:
        if row['appId'] in app_ids:
            apps.setdefault(row['appId'], row)

    def group(rows, key):
        grouped = defaultdict(list)
        for row in rows:
            app_id = key(row)
            if app_id in requested:
                grouped[app_id].append(row)
        return grouped

    def app_key(row):
        return row['appId']

    def queue_app_key(row):
        case_id = row['caseId']
        if not isinstance(case_id, str):
            raise ReviewInputError('Saved refresh report queue caseId must be a string')
        app_id, separator, _ = case_id.partition('/')
        return app_id if separator else None

    delta = packet['delta']
    review = packet['review']
    candidate = review['candidate']
    pairs = group(packet['pairs'], app_key)
    pair_changes = group(delta['pairChanges'], app_key)
    metadata_changes = group(delta['metadataFieldStatusChanges'], app_key)
    queue = group(review['queue'], queue_app_key)
    configuration = {field: group(rows, app_key) for field, rows in review['configurationChanges'].items()}
    candidate_changes = group(candidate['changes'], app_key) if candidate else {}
    added = requested.intersection(delta['addedVerifiedApps'])
    removed = requested.intersection(delta['removedVerifiedApps'])

    results = []
    for selector in selectors:
        app_id = selector[0]
        resource_id = selector[1] if len(selector) == 2 else None
        # Keep the resource's app row available for exact_view's verification flag.
        scoped = {
            **packet,
            'apps': [apps[key] for key in selector if key in apps],
            'pairs': pairs[app_id],
            'delta': {
                'addedVerifiedApps': added,
                'removedVerifiedApps': removed,
                'metadataFieldStatusChanges': metadata_changes[app_id],
                'pairChanges': pair_changes[app_id],
            },
            'review': {
                'queue': queue[app_id],
                'configurationChanges': {field: rows[app_id] for field, rows in configuration.items()},
                'candidate': {**candidate, 'changes': candidate_changes.get(app_id, [])} if candidate else None,
            },
        }
        results.append(exact_view(scoped, app_id, resource_id))
    return results
