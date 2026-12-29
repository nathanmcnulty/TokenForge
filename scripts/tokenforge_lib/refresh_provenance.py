"""Reproduce token and grant evidence from pinned inputs."""

from collections import defaultdict

from tokenforge_lib import observed_audit
from tokenforge_offline_catalog import canonical
from tokenforge_lib.refresh_rounds import grant_captures, pinned_round, require_adjacent
from tokenforge_lib.review_files import ReviewInputError
from tokenforge_lib.review_rounds import AuditVerifier


def grant_provenance(label, path, receipt, audit, plan):
    captures = grant_captures(path, plan, receipt['files'])
    listed = [source for source in audit['additionalSources'] if source.get('kind') == 'operatorReviewedTenantGrantAudit']
    if sorted(map(canonical, listed)) != sorted(canonical(source) for _, source in captures):
        raise ReviewInputError(f'The {label} audit does not match the pinned grant capture digests')
    if 'approvedGrantAudits' in plan['inputs']:
        replayed = observed_audit.grant_audit_rows(consent_captures=captures)
    elif captures:
        replayed = observed_audit.grant_audit_rows(*captures[0])
    else:
        replayed = ()

    verified = set(audit['catalog']['verifiedIds'])
    token_pairs = {(row['AppId'], row['ResourceId']) for row in audit['pairs'] if row['tokenScopeObservations']}
    expected = defaultdict(list)
    out_of_cohort = 0
    for pair, row in replayed:
        if pair in token_pairs or audit['schemaVersion'] == 2 and all(app in verified for app in pair):
            expected[pair].append(row)
        else:
            out_of_cohort += 1
    actual = {(row['AppId'], row['ResourceId']): row['tenantConsentEvidence']['observations'] for row in audit['pairs']
              if row['tenantConsentEvidence']['observations']}
    if expected.keys() != actual.keys() or any(
            sorted(map(canonical, rows)) != sorted(map(canonical, actual[pair])) for pair, rows in expected.items()):
        raise ReviewInputError(f'The {label} audit grant rows do not reproduce from the pinned captures')
    size = len(expected)
    if canonical(audit['coverage']['pairsWithTenantConsentEvidence']) != canonical(
            {'before': 0, 'after': size, 'gained': size}):
        raise ReviewInputError(f'The {label} audit grant coverage differs from the replay')
    return {
        'captureSha256': sorted(source['sha256'] for _, source in captures),
        'grantPairs': size, 'grantOnlyPairs': len(expected.keys() - token_pairs),
        'matchedGrantObservations': sum(map(len, expected.values())), 'excludedGrantObservations': out_of_cohort,
        'observationsWithAddedScopes': sum(bool(row['AddedScopes']) for rows in expected.values() for row in rows),
        'observationsWithRemovedScopes': sum(bool(row['RemovedScopes']) for rows in expected.values() for row in rows),
    }


def evidence_provenance(args):
    catalog_pins = {}
    verifier = AuditVerifier()
    old = pinned_round(args.catalog_repo, args.baseline, args.baseline_sha256, catalog_pins, verifier)
    new = pinned_round(args.catalog_repo, args.review_bundle, args.review_bundle_sha256, catalog_pins, verifier)
    require_adjacent(old[1], new[1], args.baseline_sha256)
    inventories = {}

    def reconcile(label, snapshot, path, pin):
        catalog, receipt, audit, _, plan = snapshot
        if catalog.commit not in inventories:
            inventories[catalog.commit] = observed_audit.build_token_inventory(catalog)
        inventory = inventories[catalog.commit]
        scope = inventory['scopeExports']
        if canonical(audit['catalog']) != canonical(inventory['catalog']):
            raise ReviewInputError(f'The {label} audit does not match the verified catalog inventory')
        if sorted(map(canonical, audit['scopeSources'])) != sorted(map(canonical, scope['sources'])):
            raise ReviewInputError(f'The {label} audit does not match the pinned scope export paths and digests')
        expected = sorted(map(canonical, scope['observations']))
        actual = sorted(canonical(row) for pair in audit['pairs'] for row in pair['tokenScopeObservations'])
        if actual != expected:
            raise ReviewInputError(f'The {label} audit token rows do not reproduce from the pinned scope exports')
        if (type(audit['coverage']['excludedObservations']) is not int
                or audit['coverage']['excludedObservations'] != scope['excludedObservationCount']):
            raise ReviewInputError(f'The {label} audit excluded observation count differs from the source inventory')
        result = {
            'bundleSha256': pin, 'auditSha256': receipt['files']['audit.json'], 'catalogCommit': catalog.commit,
            'scopeExports': scope['sources'], 'matchedObservations': scope['matchedObservationCount'],
            'excludedObservations': scope['excludedObservationCount'],
            'signatureValidatedObservations': sum(row['SignatureValidated'] for row in scope['observations']),
        }
        if args.grant_provenance:
            result.update(grant_provenance(label, path, receipt, audit, plan))
        return result

    return {
        'format': 'TokenForgeCatalogGrantProvenance' if args.grant_provenance else 'TokenForgeCatalogTokenProvenance',
        'schemaVersion': 1,
        'baseline': reconcile('baseline', old, args.baseline, args.baseline_sha256),
        'current': reconcile('current', new, args.review_bundle, args.review_bundle_sha256),
        'meaning': ('Grant observations reproduce from the pinned captures within each verified audit cohort. '
                    'Reported additions and removals describe historical events.'
                    if args.grant_provenance else
                    'Audit token observations reproduce from the complete pinned public scope exports. '
                    'Signature flags are carried from those exports.'),
    }
