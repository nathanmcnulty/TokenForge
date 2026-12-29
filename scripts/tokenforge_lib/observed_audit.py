"""Combine verified scope observations, metadata claims and minimized grant evidence."""

import hashlib

from tokenforge_lib import grant_replay
from tokenforge_lib.metadata_claims import (
    FIELDS, add_claim, catalog_configuration, count_fields, describe,
)
from tokenforge_offline_catalog import (
    SUPPLEMENTAL_SCOPE_PATH, WEEKLY_SCOPE_PATH, canonical, decode, regular_files,
)
from tokenforge_lib.verified_coverage import build_report_with_catalog


def read_consent(path, expected_sha256=None):
    if not path.is_file():
        raise ValueError('The approved grant audit must be a regular file')
    with path.open('rb') as stream:
        raw = stream.read(grant_replay.MAX_BYTES + 1)
    if len(raw) > grant_replay.MAX_BYTES:
        raise ValueError('Approved grant audit exceeds the input limit')
    checksum = hashlib.sha256(raw).hexdigest()
    if expected_sha256 is not None and checksum != expected_sha256:
        raise ValueError('Approved grant audit differs from its pin')
    result = grant_replay.replay(decode(raw.decode('utf-8')))
    if result['SchemaVersion'] != 2:
        raise ValueError('Approved grant audit must use minimized schema v2')
    return result['Observations'], {
        'kind': 'operatorReviewedTenantGrantAudit',
        'sha256': checksum,
    }


def minimized_grant(row):
    return {key: row[key] for key in ('ObservedAt', 'Activity', 'ScopesBefore', 'ScopesAfter',
                                     'AddedScopes', 'RemovedScopes')}


def grant_evidence(captures):
    """Join exact minimized observations while retaining each supporting capture."""
    joined = {}
    for rows, source in captures:
        for row in rows:
            pair = row['ClientAppId'], row['ResourceAppId']
            minimal = minimized_grant(row)
            key = pair, canonical(minimal)
            record, sources = joined.setdefault(key, (minimal, {}))
            sources[source['sha256']] = source
    for (pair, _), (record, sources) in sorted(joined.items()):
        yield pair, record, [sources[pin] for pin in sorted(sources)]


def grant_audit_rows(consent=(), consent_source=None, *, consent_captures=()):
    if consent_captures:
        for pair, minimal, sources in grant_evidence(consent_captures):
            yield pair, {**minimal, 'sources': sources}
    else:
        for row in consent:
            yield (row['ClientAppId'], row['ResourceAppId']), {**minimized_grant(row), 'source': consent_source}


def build_token_inventory(catalog):
    ledger, _, _ = build_token_inventory_with_catalog(catalog)
    return ledger


def build_token_inventory_with_catalog(catalog):
    paths = sorted(path for path in regular_files(catalog)
                   if WEEKLY_SCOPE_PATH.fullmatch(path) or SUPPLEMENTAL_SCOPE_PATH.fullmatch(path))
    ledger, verified, evidence = build_report_with_catalog(catalog, paths, ())
    if ledger['scopeExports']['selection'] != 'complete':
        raise ValueError('A complete pinned scope inventory is required')
    return ledger, verified, evidence


def build_audit(catalog, additional_apps, additional_source, consent=(), consent_source=None,
                configuration=None, configuration_sources=(), retained_configuration=None, *, consent_captures=(),
                include_grant_only_pairs=False):
    return build_audit_from_inventory(
        build_token_inventory_with_catalog(catalog), additional_apps, additional_source, consent, consent_source,
        configuration, configuration_sources, retained_configuration, consent_captures=consent_captures,
        include_grant_only_pairs=include_grant_only_pairs,
    )


def build_audit_from_inventory(inventory, additional_apps, additional_source, consent, consent_source,
                                configuration, configuration_sources, retained_configuration, *, consent_captures,
                                include_grant_only_pairs):
    """Read the inventory without modifying it. The report borrows nested catalog rows."""
    ledger, verified, evidence = inventory
    scope = ledger['scopeExports']
    pairs = {}
    for row in scope['observations']:
        pairs.setdefault((row['ClientId'], row['ResourceId']), []).append(row)

    token_pair_count = len(pairs)
    consent_by_pair = {}

    for pair, row in grant_audit_rows(consent, consent_source, consent_captures=consent_captures):
        if include_grant_only_pairs and all(app in verified for app in pair):
            pairs.setdefault(pair, [])
        if pair in pairs:
            consent_by_pair.setdefault(pair, []).append(row)

    clients = []
    declared = {}
    configuration = configuration or {}
    retained_configuration = retained_configuration or {}
    configuration_baseline = []
    for app_id in sorted({key[0] for key in pairs}):
        verification = evidence[app_id]
        attrs = verified[app_id].get('Records', {}).get('Discovery///', {}).get('Attributes', {})
        fields = catalog_configuration(verification, attrs)
        for claim in attrs.get('SourceClaims') or []:
            source = {'kind': 'publishedCatalogClaim', 'path': 'applications.json',
                      'url': claim['Location'], 'label': claim['Evidence']}
            for grant in claim.get('Grants') or []:
                pair = (app_id, grant['ResourceId'])
                if pair in pairs:
                    declared.setdefault(pair, []).append({'scopes': grant['Scopes'], 'source': source})
        before = describe(fields)
        for name in sorted(additional_apps.get(app_id, ())):
            add_claim(fields, 'Name', name, additional_source)
            add_claim(fields, 'Ownership', 'Microsoft', additional_source)
        if configuration_sources:
            configuration_baseline.append({'after': describe(fields)})
        for field, value, source in retained_configuration.get(app_id, ()):
            add_claim(fields, field, value, source, explicit_empty=True)
        for field, value, source in configuration.get(app_id, ()):
            add_claim(fields, field, value, source, explicit_empty=True)
        clients.append({'AppId': app_id, 'catalogVerification': verification,
                        'before': before, 'after': describe(fields)})

    before = count_fields(clients, 'before')
    after = count_fields(clients, 'after')
    report = {
        'format': 'TokenForgeObservedClientAudit', 'schemaVersion': 2 if include_grant_only_pairs else 1,
        'catalog': ledger['catalog'],
        'scopeSources': scope['sources'],
        'additionalSources': [source for source in (additional_source, consent_source, *configuration_sources) if source]
                             + sorted((source for _, source in consent_captures), key=lambda source: source['sha256']),
        'clients': clients,
        'pairs': [{'AppId': app_id, 'ResourceId': resource_id,
                   'publishedPermissionClaims': declared.get((app_id, resource_id), []),
                   'tenantConsentEvidence': {
                       'status': 'observed' if (app_id, resource_id) in consent_by_pair else 'unknown',
                       'observations': consent_by_pair.get((app_id, resource_id), []),
                   },
                   'tokenScopeObservations': pairs[app_id, resource_id]}
                  for app_id, resource_id in sorted(pairs)],
        'coverage': {
            'clients': len(clients), 'pairs': len(pairs), 'observations': scope['matchedObservationCount'],
            'excludedObservations': scope['excludedObservationCount'],
            'fields': {
                field: {'before': before[field], 'after': after[field],
                        'clientsWithNewEvidence': sum(
                            client['after'][field]['claims'] != client['before'][field]['claims']
                            for client in clients),
                        'clientsNewlyKnown': sum(
                            client['before'][field]['status'] == 'unknown'
                            and client['after'][field]['status'] != 'unknown' for client in clients)}
                for field in FIELDS
            },
            'pairsWithTokenScopeEvidence': {'before': token_pair_count, 'after': token_pair_count, 'gained': 0},
            'pairsWithPublishedPermissionClaims': len(declared),
            'pairsWithTenantConsentEvidence': {'before': 0, 'after': len(consent_by_pair),
                                               'gained': len(consent_by_pair)},
        },
        'disclaimer': scope['disclaimer'],
    }
    if include_grant_only_pairs:
        report['coverage']['grantOnlyPairs'] = len(pairs) - token_pair_count
    if configuration_sources:
        scoped_clients = {client['AppId'] for client in clients}
        if outside := set(configuration) - scoped_clients:
            raise ValueError(f'Reviewed configuration includes AppIds outside this cohort: {", ".join(sorted(outside))}')
        prior = count_fields(configuration_baseline, 'after')
        report['coverage']['configurationEnrichment'] = {
            field: {'before': prior[field], 'after': after[field],
                    'clientsWithNewEvidence': sum(
                        client['after'][field]['claims'] != baseline['after'][field]['claims']
                        for client, baseline in zip(clients, configuration_baseline)),
                    'clientsNewlyKnown': prior[field]['unknown'] - after[field]['unknown']}
            for field in FIELDS
        }
    return report
