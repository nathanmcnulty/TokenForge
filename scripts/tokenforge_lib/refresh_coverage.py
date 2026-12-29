"""Aggregate and compare contributions from pinned catalog review evidence."""

from collections import Counter, defaultdict
from dataclasses import dataclass, replace

from tokenforge_lib import metadata_claims, observed_audit
from tokenforge_catalog_metadata import app_metadata, discovery_attributes
from tokenforge_offline_catalog import CATALOG_PATHS, canonical, decode
from tokenforge_lib.refresh_rounds import grant_captures, pinned_round, verified_clients
from tokenforge_refresh_sources import SourceCoverage
from tokenforge_lib.review_files import MAX_FILE, ReviewInputError, digest, file_bytes
from tokenforge_lib.review_plan import grant_capture_entries

KINDS = ('tokenObservation', 'publishedPermissionClaim', 'directoryGrantEvent')


@dataclass
class RoundCoverage:
    receipt: dict
    plan: dict
    cases: list
    comparison: dict
    apps: dict
    pairs: dict
    stats: dict
    sources: SourceCoverage | None
    coverage_inputs: str


def scope_state():
    return {'known': False, 'values': set()}


def summarize(scopes):
    return sorted(scopes['values']) if scopes['known'] else None


def accumulate(scopes, values):
    if values is not None:
        scopes['values'].update(values)
        scopes['known'] = True


def published_grants(attributes):
    for claim in attributes.get('SourceClaims') or ():
        for grant in claim.get('Grants') or ():
            yield grant, claim['Location'], claim['Evidence']


def round_coverage(repo, path, pin, *, attribute_sources=False, catalog_pins=None, previous=None, selection=None,
                   audit_verifier=None):
    snapshot = pinned_round(repo, path, pin, catalog_pins, audit_verifier)
    return coverage_from_round(path, snapshot, attribute_sources=attribute_sources, previous=previous,
                               selection=selection)


def coverage_from_round(path, snapshot, *, attribute_sources=False, previous=None, selection=None):
    catalog, receipt, audit, cases, plan = snapshot
    files = receipt['files']
    comparison = decode(file_bytes(path / 'comparison.json', MAX_FILE, files['comparison.json']))
    coverage_inputs = digest(canonical((
        catalog.commit, attribute_sources, selection, audit['catalog']['verifiedIds'], audit['clients'],
        audit['scopeSources'], audit['pairs'], audit['coverage']['excludedObservations'],
        'approvedGrantAudits' in plan['inputs'],
        [capture['sha256'] for capture in grant_capture_entries(plan)],
    )))
    # Both bundles have already passed full verification. Reuse only derived
    # coverage. The comparison, plan and review decisions belong to this round.
    if previous is not None and coverage_inputs == previous.coverage_inputs:
        return replace(previous, receipt=receipt, plan=plan, cases=cases, comparison=comparison)

    pairs = defaultdict(lambda: {kind: scope_state() | {'rows': []} for kind in KINDS})
    clients = verified_clients(catalog, audit)
    attribution = SourceCoverage() if attribute_sources else None
    scope_artifacts = {entry['path']: entry['sha256'] for entry in audit['scopeSources']} if attribution else {}

    def add(pair, kind, record, *scope_lists, location=None, artifact=None):
        if selection is not None and pair[0] != selection[0]:
            return
        if pair[0] not in clients or pair[1] not in clients:
            excluded[kind] += 1
            return
        source = pairs[pair][kind]
        source['rows'].append(digest(canonical(record)))
        for scopes in scope_lists:
            accumulate(source, scopes)
        if attribution is not None and location is not None:
            attribution.scopes(kind, location, artifact, pair, scope_lists)

    excluded = {kind: 0 for kind in KINDS}
    excluded['tokenObservation'] = audit['coverage']['excludedObservations']
    for pair in audit['pairs']:
        key = pair['AppId'], pair['ResourceId']
        for row in pair['tokenScopeObservations']:
            location = row.get('SourcePath')
            if attribution is not None and location not in scope_artifacts:
                raise ReviewInputError('A token observation is missing its pinned scope export')
            add(key, 'tokenObservation', row, row['Scopes'], location=location,
                artifact=scope_artifacts.get(location))
    # Retain the requested resource as well so the exact view can report
    # verified membership even when there is no evidence for the pair.
    app_ids = clients.keys() if selection is None else clients.keys() & set(selection)
    attributes = discovery_attributes(clients, app_ids)
    for app, attrs in attributes.items():
        for grant, location, label in published_grants(attrs):
            add((app, grant['ResourceId']), 'publishedPermissionClaim',
                {'grant': grant, 'source': location, 'label': label}, grant['Scopes'],
                location=location, artifact=files['snapshot/applications.json'])
    captures = grant_captures(path, plan, files)
    if 'approvedGrantAudits' in plan['inputs']:
        for pair, row, sources in observed_audit.grant_evidence(captures):
            record = {**row, 'ClientAppId': pair[0], 'ResourceAppId': pair[1]}
            scopes = (row['ScopesBefore'], row['ScopesAfter'])
            add(pair, 'directoryGrantEvent', record, *scopes)
            if attribution is not None and pair[0] in clients and pair[1] in clients:
                for source in sources:
                    pin = source['sha256']
                    attribution.scopes('directoryGrantEvent', f'reviewed directory grant audit {pin}', pin, pair, scopes)
    elif captures:
        (events, source), = captures
        pin = source['sha256']
        for row in events:
            key = row['ClientAppId'], row['ResourceAppId']
            minimal = {name: value for name, value in row.items() if name != 'GrantId'}
            add(key, 'directoryGrantEvent', minimal, row['ScopesBefore'], row['ScopesAfter'],
                location=f'reviewed directory grant audit {pin}', artifact=pin)

    audited_fields = {client['AppId']: client['after'] for client in audit['clients']}
    by_pair = {pair: {kind: {'records': len(item['rows']), 'scopes': summarize(item),
                            'evidenceSha256': digest(canonical(sorted(item['rows']))) if item['rows'] else None}
                      for kind, item in sources.items()}
               for pair, sources in sorted(pairs.items())}
    by_app = defaultdict(list)
    for app, resource in by_pair:
        by_app[app].append(resource)
    apps = {}
    catalog_files = {name: files[f'snapshot/{name}'] for name in CATALOG_PATHS} if attribution else {}
    for row, fields in app_metadata(catalog, attributes, audited_fields):
        app = row['appId']
        apps[app] = row | {'resources': by_app[app]}
        if attribution is not None:
            for field, metadata in fields.items():
                for claim in metadata['claims']:
                    attribution.configuration(app, field, claim, catalog_files)
    if selection is not None:
        return RoundCoverage(receipt, plan, cases, comparison, apps, by_pair, {}, attribution, coverage_inputs)

    per_source = {}
    for kind in KINDS:
        observed = [pair for pair, sources in by_pair.items() if sources[kind]['records']]
        per_source[kind] = {
            'pairs': len(observed), 'clients': len({app for app, _ in observed}),
            'resources': len({resource for _, resource in observed}),
            'records': sum(by_pair[pair][kind]['records'] for pair in observed),
            'pairsWithKnownScopes': sum(by_pair[pair][kind]['scopes'] is not None for pair in observed),
            'recordsOutsideVerifiedPairs': excluded[kind],
        }
    per_source['tokenObservation']['signatureValidatedRecords'] = sum(
        record['SignatureValidated'] for pair in audit['pairs'] for record in pair['tokenScopeObservations'])
    stats = {
        'verifiedApps': len(apps), 'pairsWithAnyEvidence': len(by_pair),
        'appsWithoutAnyPairEvidence': sum(not app['resources'] for app in apps.values()),
        'reviewAuditedApps': len(audited_fields), 'directoryGrantInputSupplied': bool(captures),
        'metadataFields': {field: dict(Counter(app['metadataFields'][field] for app in apps.values()))
                           for field in metadata_claims.FIELDS},
        'bySource': per_source,
    }
    return RoundCoverage(receipt, plan, cases, comparison, apps, by_pair, stats, attribution, coverage_inputs)


def changes(before, after):
    old_apps, old_pairs = before.apps, before.pairs
    new_apps, new_pairs = after.apps, after.pairs
    pair_changes = []
    for app, resource in sorted(old_pairs.keys() | new_pairs.keys()):
        a = old_pairs.get((app, resource), {})
        b = new_pairs.get((app, resource), {})
        if a == b:
            continue
        pair_changes.append({'appId': app, 'resourceId': resource, 'sources': [
            {'kind': kind, 'before': a.get(kind), 'after': b.get(kind)}
            for kind in KINDS if a.get(kind) != b.get(kind)]})
    field_changes = [
        {'appId': app, 'field': field, 'before': old_apps[app]['metadataFields'][field],
         'after': new_apps[app]['metadataFields'][field]}
        for app in sorted(old_apps.keys() & new_apps.keys()) for field in metadata_claims.FIELDS
        if old_apps[app]['metadataFields'][field] != new_apps[app]['metadataFields'][field]]
    resolved = {'observed', 'conflicting'}
    return {
        'addedVerifiedApps': sorted(new_apps.keys() - old_apps.keys()),
        'removedVerifiedApps': sorted(old_apps.keys() - new_apps.keys()),
        'newlyKnownMetadataFields': sum(row['after'] in resolved and row['before'] not in resolved
                                        for row in field_changes),
        'newlyKnownPairScopesBySource': {
            kind: sum(item['after'] is not None and item['after']['scopes'] is not None
                      and (item['before'] is None or item['before']['scopes'] is None)
                      for row in pair_changes for item in row['sources'] if item['kind'] == kind)
            for kind in KINDS},
        'metadataFieldStatusChanges': field_changes,
        'pairChanges': pair_changes,
    }


def scope_support(sources):
    by_scope = defaultdict(list)
    for kind in KINDS:
        for scope in sources[kind]['scopes'] or ():
            by_scope[scope].append(kind)
    return {scope: tuple(kinds) for scope, kinds in by_scope.items()}
