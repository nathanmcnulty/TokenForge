"""Report metadata status and claim changes across pinned reviews."""

from tokenforge_lib import audit_comparison, metadata_claims
from tokenforge_catalog_metadata import app_metadata, discovery_attributes
from tokenforge_lib.refresh_rounds import pinned_round, require_adjacent, verified_clients
from tokenforge_lib.review_rounds import AuditVerifier

METADATA_STATUSES = ('unknown', 'observed', 'conflicting')
METADATA_BASES = ('reviewAudit', 'publishedCatalog')


def metadata_coverage(args):
    catalog, receipt, audit, _, plan = pinned_round(
        args.catalog_repo, args.review_bundle, args.review_bundle_sha256)
    clients = verified_clients(catalog, audit)
    audited_fields = {client['AppId']: client['after'] for client in audit['clients']}
    fields = (args.metadata_field,) if args.metadata_field else metadata_claims.FIELDS
    counts = {field: {group: dict.fromkeys(METADATA_STATUSES, 0)
                      for group in ('verified', *METADATA_BASES)} for field in fields}
    denominators = dict.fromkeys(('verified', *METADATA_BASES), 0)
    matches = []
    for row, _ in app_metadata(catalog, discovery_attributes(clients, clients), audited_fields):
        basis = row['metadataBasis']
        denominators[basis] += 1
        denominators['verified'] += 1
        statuses = {field: row['metadataFields'][field] for field in fields}
        for field, status in statuses.items():
            counts[field][basis][status] += 1
            counts[field]['verified'][status] += 1
        if ((args.metadata_basis is None or basis == args.metadata_basis)
                and (args.metadata_status is None or statuses[args.metadata_field] == args.metadata_status)):
            matches.append(row | {'metadataFields': statuses})
    offset = args.metadata_offset if args.metadata_offset is not None else 0
    limit = args.metadata_limit if args.metadata_limit is not None else 50
    page = matches[offset:offset + limit] if limit else matches[offset:]
    return {
        'format': 'TokenForgeCatalogMetadataCoverage', 'schemaVersion': 1, 'asOf': plan['asOf'],
        'current': {'bundleSha256': args.review_bundle_sha256, 'catalogCommit': receipt['catalogCommit']},
        'denominators': denominators, 'statusCounts': counts,
        'filters': {'field': args.metadata_field, 'status': args.metadata_status, 'basis': args.metadata_basis},
        'page': {'offset': offset, 'limit': limit, 'matchedApps': len(matches),
                 'nextOffset': offset + len(page) if offset + len(page) < len(matches) else None},
        'apps': page,
    }


def metadata_changes(args):
    catalog_pins = {}
    verifier = AuditVerifier()
    baseline = pinned_round(args.catalog_repo, args.baseline, args.baseline_sha256, catalog_pins, verifier)
    current = pinned_round(args.catalog_repo, args.review_bundle, args.review_bundle_sha256, catalog_pins, verifier)
    require_adjacent(baseline[1], current[1], args.baseline_sha256)

    def index(snapshot):
        catalog, _, audit, _, _ = snapshot
        clients = verified_clients(catalog, audit)
        audited_fields = {row['AppId']: row['after'] for row in audit['clients']}
        return {row['appId']: (row['metadataBasis'], fields)
                for row, fields in app_metadata(catalog, discovery_attributes(clients, clients), audited_fields)}

    old, new = index(baseline), index(current)
    shared = old.keys() & new.keys()
    entered = sorted(new.keys() - old.keys())
    left = sorted(old.keys() - new.keys())
    counts = {field: dict.fromkeys(('newlyDocumented', 'becameUnknown', 'valuesChanged', 'claimSetOnly',
                                  'statusChanged', 'observedToObserved'), 0)
              for field in metadata_claims.FIELDS}
    changed_apps = basis_changes = 0
    matches = []
    for app in sorted(shared):
        old_basis, old_fields = old[app]
        new_basis, new_fields = new[app]
        basis_changed = old_basis != new_basis
        basis_changes += basis_changed
        field_changes = {}
        app_changed = basis_changed
        for field, totals in counts.items():
            delta = audit_comparison.compare_field(old_fields[field], new_fields[field])
            if delta is None:
                continue
            app_changed = True
            kind = 'claimSetOnly' if delta['valueChange'] == 'unchanged' else delta['valueChange']
            totals[kind] += 1
            before, after = delta['baselineStatus'], delta['currentStatus']
            totals['statusChanged'] += before != after
            totals['observedToObserved'] += kind == 'valuesChanged' and before == after == 'observed'
            if args.metadata_field is None or field == args.metadata_field:
                field_changes[field] = {
                    'change': kind, 'baselineStatus': before, 'currentStatus': after,
                    'addedClaims': len(delta['addedClaims']), 'removedClaims': len(delta['removedClaims']),
                    'observationDateAdvanced': delta['observationDateAdvanced'],
                }
        changed_apps += app_changed
        if field_changes or basis_changed:
            matches.append({'appId': app, 'baselineBasis': old_basis, 'currentBasis': new_basis,
                            'fieldChanges': field_changes})

    offset = args.metadata_offset if args.metadata_offset is not None else 0
    limit = args.metadata_limit if args.metadata_limit is not None else 50
    page = matches[offset:offset + limit] if limit else matches[offset:]
    return {
        'format': 'TokenForgeCatalogMetadataChanges', 'schemaVersion': 1,
        'baseline': {'bundleSha256': args.baseline_sha256, 'catalogCommit': baseline[1]['catalogCommit'],
                     'asOf': baseline[4]['asOf']},
        'current': {'bundleSha256': args.review_bundle_sha256, 'catalogCommit': current[1]['catalogCommit'],
                    'asOf': current[4]['asOf']},
        'denominators': {'baselineVerified': len(old), 'currentVerified': len(new), 'sharedVerified': len(shared)},
        'cohortChanges': {'entered': entered, 'left': left},
        'changeCounts': {'entered': len(entered), 'left': len(left), 'changedSharedApps': changed_apps,
                         'unchangedSharedApps': len(shared) - changed_apps, 'basisChangedApps': basis_changes,
                         'fields': counts},
        'filters': {'field': args.metadata_field},
        'page': {'offset': offset, 'limit': limit, 'matchedApps': len(matches),
                 'nextOffset': offset + len(page) if offset + len(page) < len(matches) else None},
        'apps': page,
    }
