#!/usr/bin/env python3
"""Report coverage from pinned offline catalog review evidence."""

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from importlib import import_module
from pathlib import Path
import subprocess

from tokenforge_offline_catalog import (
    CATALOG_PATHS, app_id_is_canonical, canonical, decode, OfflineCatalog, read_blob, utc_timestamp,
)
from tokenforge_refresh_sources import SourceCoverage, compare_sources

rounds = import_module('Run-TokenForgeCatalogReview')
staging = import_module('Stage-TokenForgeCatalogAudienceReview')
KINDS = ('tokenObservation', 'publishedPermissionClaim', 'directoryGrantEvent')
TOKEN_ONLY_FILTER = 'tokenOnly'
MAX_TIMELINE_PAIRS = 50
MAX_SAVED_LOOKUPS = 25
METADATA_STATUSES = ('unknown', 'observed', 'conflicting')
METADATA_BASES = ('reviewAudit', 'publishedCatalog')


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


def pinned_round(repo, path, pin, catalog_pins=None, audit_verifier=None):
    receipt, audit, cases = rounds.verify_bundle(path, pin, audit_verifier=audit_verifier)
    files = receipt['files']
    catalog = OfflineCatalog(repo, receipt['catalogCommit'])
    pins = None if catalog_pins is None else catalog_pins.get(catalog.commit)
    if pins is None:
        pins = {name: read_blob(catalog, name)[1]['sha256'] for name in CATALOG_PATHS}
        if catalog_pins is not None:
            catalog_pins[catalog.commit] = pins
    if any(value != files[f'snapshot/{name}'] for name, value in pins.items()):
        raise rounds.ReviewInputError('The review snapshot differs from the pinned catalog')
    plan = decode(rounds.file_bytes(path / 'plan.json', rounds.MAX_RECEIPT, files['plan.json']))
    return catalog, receipt, audit, cases, plan


def grant_captures(path, plan, files):
    captures = []
    for grant_input in rounds.grant_capture_entries(plan):
        name = f'inputs/{grant_input["file"]}'
        if files.get(name) != grant_input['sha256']:
            raise rounds.ReviewInputError('The directory grant input differs from the plan')
        captures.append(rounds.audit_tool.read_consent(path / name, grant_input['sha256']))
    return captures


def require_adjacent(old, new, baseline_pin):
    if (new['previousBundleSha256'] != baseline_pin or new['files']['baseline.json'] != old['files']['audit.json']):
        raise rounds.ReviewInputError('The current round must directly follow the pinned baseline round')


def round_coverage(repo, path, pin, *, attribute_sources=False, catalog_pins=None, previous=None, selection=None,
                   audit_verifier=None):
    snapshot = pinned_round(repo, path, pin, catalog_pins, audit_verifier)
    return coverage_from_round(path, snapshot, attribute_sources=attribute_sources, previous=previous,
                               selection=selection)


def verified_clients(catalog, audit):
    clients = catalog.partition(True)['Applications']
    if clients.keys() != set(audit['catalog']['verifiedIds']):
        raise rounds.ReviewInputError('Verified AppIds differ from the audit denominator')
    return clients


def discovery_attributes(clients, app_ids):
    return {app: clients[app].get('Records', {}).get('Discovery///', {}).get('Attributes', {})
            for app in sorted(app_ids)}


def app_metadata(catalog, attributes, audited_fields):
    verification = catalog.verified_evidence()
    for app, attrs in attributes.items():
        fields = audited_fields.get(app)
        if fields is None:
            fields = rounds.audit_tool.describe(rounds.audit_tool.catalog_configuration(verification[app], attrs))
        yield {
            'appId': app,
            'metadataBasis': 'reviewAudit' if app in audited_fields else 'publishedCatalog',
            'metadataFields': {field: value['status'] for field, value in fields.items()},
        }, fields


def metadata_coverage(args):
    catalog, receipt, audit, _, plan = pinned_round(
        args.catalog_repo, args.review_bundle, args.review_bundle_sha256)
    clients = verified_clients(catalog, audit)
    audited_fields = {client['AppId']: client['after'] for client in audit['clients']}
    fields = (args.metadata_field,) if args.metadata_field else rounds.audit_tool.FIELDS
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
    verifier = rounds.AuditVerifier()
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
              for field in rounds.audit_tool.FIELDS}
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
            delta = rounds.compare_tool.compare_field(old_fields[field], new_fields[field])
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


def coverage_from_round(path, snapshot, *, attribute_sources=False, previous=None, selection=None):
    catalog, receipt, audit, cases, plan = snapshot
    files = receipt['files']
    comparison = decode(rounds.file_bytes(path / 'comparison.json', rounds.MAX_FILE, files['comparison.json']))
    coverage_inputs = rounds.digest(canonical((
        catalog.commit, attribute_sources, selection, audit['catalog']['verifiedIds'], audit['clients'],
        audit['scopeSources'], audit['pairs'], audit['coverage']['excludedObservations'],
        'approvedGrantAudits' in plan['inputs'],
        [capture['sha256'] for capture in rounds.grant_capture_entries(plan)],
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
        source['rows'].append(rounds.digest(canonical(record)))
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
                raise rounds.ReviewInputError('A token observation is missing its pinned scope export')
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
        for pair, row, sources in rounds.audit_tool.grant_evidence(captures):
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
                            'evidenceSha256': rounds.digest(canonical(sorted(item['rows']))) if item['rows'] else None}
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
                           for field in rounds.audit_tool.FIELDS},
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
        for app in sorted(old_apps.keys() & new_apps.keys()) for field in rounds.audit_tool.FIELDS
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


def scope_gaps(old, new, baseline_pin, current_pin, limit, source):
    def partition(coverage):
        pairs = {pair: scope_support(sources) for pair, sources in coverage.pairs.items()}
        counts = Counter(kinds for scopes in pairs.values() for kinds in scopes.values())
        return pairs, {
            'catalogCommit': coverage.receipt['catalogCommit'],
            'verifiedApps': coverage.stats['verifiedApps'],
            'appsWithoutAnyPairEvidence': coverage.stats['appsWithoutAnyPairEvidence'],
            'pairsWithAnyEvidence': len(pairs),
            'pairsWithoutNamedScopes': sum(not scopes for scopes in pairs.values()),
            'pairScopeCountsBySourceCombination': [
                {'sources': list(kinds), 'count': count} for kinds, count in sorted(counts.items())],
            'sourceCoverage': coverage.stats['bySource'],
            'directoryGrantInputSupplied': coverage.stats['directoryGrantInputSupplied'],
        }

    before, baseline = partition(old)
    after, current = partition(new)
    transitions = Counter()
    queue = []
    for app, resource in sorted(before.keys() | after.keys()):
        pair = app, resource
        previous, observed = before.get(pair, {}), after.get(pair, {})
        for scope in previous.keys() | observed.keys():
            a, b = previous.get(scope, ()), observed.get(scope, ())
            if a != b:
                transitions[a, b] += 1
        single_source = {kind: sorted(scope for scope, kinds in observed.items() if kinds == (kind,))
                         for kind in KINDS}
        count = sum(map(len, single_source.values()))
        if count:
            newly_single_source = sum(previous.get(scope) != (kind,)
                                      for kind, scopes in single_source.items() for scope in scopes)
            queue.append({'appId': app, 'resourceId': resource, 'singleSourceScopeCount': count,
                          'newSingleSourceScopeCount': newly_single_source, 'singleSourceScopes': single_source,
                          'scopeEvidence': new.pairs[pair]})
    queue.sort(key=lambda row: (-(len(row['singleSourceScopes'][source]) if source else row['singleSourceScopeCount']),
                               -row['newSingleSourceScopeCount'], row['appId'], row['resourceId']))
    matching = [row for row in queue if source is None or row['singleSourceScopes'][source]]
    return {
        'format': 'TokenForgeCatalogScopeGaps', 'schemaVersion': 1,
        'baseline': {'bundleSha256': baseline_pin, **baseline},
        'current': {'bundleSha256': current_pin, **current},
        'scopeSupportChanges': [{'before': list(a), 'current': list(b), 'count': count}
                                for (a, b), count in sorted(transitions.items())],
        'queueSelection': {'source': source, 'totalPairs': len(queue), 'matchingPairs': len(matching),
                           'limit': limit or None},
        'reviewQueue': matching[:limit] if limit else matching,
        'meaning': 'Counts use exact verified client, resource, and case-sensitive scope tuples. '
                   'Source combinations describe only supplied historical evidence. Missing evidence does not '
                   'establish absence, and overlap does not establish independent corroboration or current access.',
    }


def token_dates(audit, as_of, stale_days):
    dates = defaultdict(dict)
    sources = {entry['path']: entry['sha256'] for entry in audit['scopeSources']}
    cutoff = as_of.isoformat()
    for pair in audit['pairs']:
        for row in pair['tokenScopeObservations']:
            observed = utc_timestamp(row['ObservedAt']) + 'Z'
            location = row['SourcePath']
            if location not in sources or not rounds.SHA256.fullmatch(sources[location]):
                raise rounds.ReviewInputError('A token observation is missing its pinned scope export')
            future = observed[:10] > cutoff
            roles = ['latestFuture'] if future else ['latestObservation']
            if not future and row['SignatureValidated']:
                roles.append('latestSignatureValidated')
            entry = {'observedAt': observed, 'sourcePath': location, 'sourceSha256': sources[location],
                     'signatureValidated': row['SignatureValidated']}
            order = observed, row['SignatureValidated'], location
            for scope in row['Scopes']:
                scope_dates = dates[pair['AppId'], pair['ResourceId'], scope]
                for role in roles:
                    if role not in scope_dates or order > scope_dates[role][0]:
                        scope_dates[role] = order, entry

    result = {}
    for key, observations in dates.items():
        values = {role: observations[role][1] if role in observations else None
                  for role in ('latestObservation', 'latestSignatureValidated', 'latestFuture')}
        latest = values['latestObservation']
        age = (as_of - rounds.plain_date(latest['observedAt'][:10])).days if latest else None
        state = 'futureOnly' if age is None else 'stale' if age >= stale_days else 'recent'
        result[key] = {'status': state, 'ageDays': age, **values}
    return result


def token_freshness(args):
    catalog_pins = {}
    verifier = rounds.AuditVerifier()
    baseline_catalog, old_receipt, old_audit, _, _ = pinned_round(
        args.catalog_repo, args.baseline, args.baseline_sha256, catalog_pins, verifier)
    snapshot = pinned_round(
        args.catalog_repo, args.review_bundle, args.review_bundle_sha256, catalog_pins, verifier)
    current_catalog, new_receipt, new_audit, _, plan = snapshot
    require_adjacent(old_receipt, new_receipt, args.baseline_sha256)
    verified = set(baseline_catalog.partition(True)['Applications'])
    current_verified = verified if current_catalog.commit == baseline_catalog.commit else set(
        current_catalog.partition(True)['Applications'])
    if verified != set(old_audit['catalog']['verifiedIds']) or current_verified != set(new_audit['catalog']['verifiedIds']):
        raise rounds.ReviewInputError('Verified AppIds differ from the audit denominator')
    as_of = rounds.plain_date(plan['asOf'])
    stale_days = args.token_freshness_days if args.token_freshness_days is not None else plan['staleAfterDays']
    before = token_dates(old_audit, as_of, stale_days)
    current = token_dates(new_audit, as_of, stale_days)
    if args.token_freshness_token_only:
        coverage = coverage_from_round(args.review_bundle, snapshot)
        support = {pair: scope_support(sources) for pair, sources in coverage.pairs.items()}

    def totals(receipt, pin, rows):
        return {
            'bundleSha256': pin, 'catalogCommit': receipt['catalogCommit'], 'pairScopes': len(rows),
            'statuses': {status: sum(row['status'] == status for row in rows.values())
                         for status in ('recent', 'stale', 'futureOnly')},
            'pairScopesWithSignatureValidatedObservation': sum(
                row['latestSignatureValidated'] is not None for row in rows.values()),
            'pairScopesWithFutureObservations': sum(row['latestFuture'] is not None for row in rows.values()),
        }

    missing = 'absentFromSuppliedAudit'
    transitions = Counter()
    queue = []
    for app, resource, scope in sorted(before.keys() | current.keys()):
        key = app, resource, scope
        old, new = before.get(key), current.get(key)
        old_state, new_state = (row['status'] if row else missing for row in (old, new))
        if old_state != new_state:
            transitions[old_state, new_state] += 1
        if new is None or new_state != 'recent' or new['latestFuture'] is not None:
            if args.token_freshness_token_only and (
                new is None or support.get((app, resource), {}).get(scope) != ('tokenObservation',)
            ):
                continue
            queue.append({'appId': app, 'resourceId': resource, 'scope': scope, 'baseline': old, 'current': new})
    queue.sort(key=lambda row: (
        0 if row['current'] and row['current']['latestFuture'] else 1 if row['current'] else 2,
        -(row['current']['ageDays'] or 0) if row['current'] else 0, row['appId'], row['resourceId'], row['scope'],
    ))
    limit = args.token_freshness_limit if args.token_freshness_limit is not None else 50
    return {
        'format': 'TokenForgeCatalogTokenFreshness', 'schemaVersion': 1,
        'asOf': as_of.isoformat(), 'staleAfterDays': stale_days,
        'baseline': totals(old_receipt, args.baseline_sha256, before),
        'current': totals(new_receipt, args.review_bundle_sha256, current),
        'statusChanges': [{'baseline': old, 'current': new, 'count': count}
                          for (old, new), count in sorted(transitions.items())],
        'matchingReviewItems': len(queue), 'reviewLimit': limit or None,
        **({'reviewFilter': TOKEN_ONLY_FILTER} if args.token_freshness_token_only else {}),
        'reviewQueue': queue[:limit] if limit else queue,
        'meaning': 'Freshness measures UTC dates of supplied token observations. Future-dated observations do not '
                   'contribute to age. Absence from a round does not demonstrate revocation or loss of access.',
    }


def grant_provenance(label, path, receipt, audit, plan):
    captures = grant_captures(path, plan, receipt['files'])
    listed = [source for source in audit['additionalSources'] if source.get('kind') == 'operatorReviewedTenantGrantAudit']
    if sorted(map(canonical, listed)) != sorted(canonical(source) for _, source in captures):
        raise rounds.ReviewInputError(f'The {label} audit does not match the pinned grant capture digests')
    if 'approvedGrantAudits' in plan['inputs']:
        replayed = rounds.audit_tool.grant_audit_rows(consent_captures=captures)
    elif captures:
        replayed = rounds.audit_tool.grant_audit_rows(*captures[0])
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
        raise rounds.ReviewInputError(f'The {label} audit grant rows do not reproduce from the pinned captures')
    size = len(expected)
    if canonical(audit['coverage']['pairsWithTenantConsentEvidence']) != canonical(
            {'before': 0, 'after': size, 'gained': size}):
        raise rounds.ReviewInputError(f'The {label} audit grant coverage differs from the replay')
    return {
        'captureSha256': sorted(source['sha256'] for _, source in captures),
        'grantPairs': size, 'grantOnlyPairs': len(expected.keys() - token_pairs),
        'matchedGrantObservations': sum(map(len, expected.values())), 'excludedGrantObservations': out_of_cohort,
        'observationsWithAddedScopes': sum(bool(row['AddedScopes']) for rows in expected.values() for row in rows),
        'observationsWithRemovedScopes': sum(bool(row['RemovedScopes']) for rows in expected.values() for row in rows),
    }


def evidence_provenance(args):
    catalog_pins = {}
    verifier = rounds.AuditVerifier()
    old = pinned_round(args.catalog_repo, args.baseline, args.baseline_sha256, catalog_pins, verifier)
    new = pinned_round(args.catalog_repo, args.review_bundle, args.review_bundle_sha256, catalog_pins, verifier)
    require_adjacent(old[1], new[1], args.baseline_sha256)
    inventories = {}

    def reconcile(label, snapshot, path, pin):
        catalog, receipt, audit, _, plan = snapshot
        if catalog.commit not in inventories:
            inventories[catalog.commit] = rounds.audit_tool.build_token_inventory(catalog)
        inventory = inventories[catalog.commit]
        scope = inventory['scopeExports']
        if canonical(audit['catalog']) != canonical(inventory['catalog']):
            raise rounds.ReviewInputError(f'The {label} audit does not match the verified catalog inventory')
        if sorted(map(canonical, audit['scopeSources'])) != sorted(map(canonical, scope['sources'])):
            raise rounds.ReviewInputError(f'The {label} audit does not match the pinned scope export paths and digests')
        expected = sorted(map(canonical, scope['observations']))
        actual = sorted(canonical(row) for pair in audit['pairs'] for row in pair['tokenScopeObservations'])
        if actual != expected:
            raise rounds.ReviewInputError(f'The {label} audit token rows do not reproduce from the pinned scope exports')
        if (type(audit['coverage']['excludedObservations']) is not int
                or audit['coverage']['excludedObservations'] != scope['excludedObservationCount']):
            raise rounds.ReviewInputError(f'The {label} audit excluded observation count differs from the source inventory')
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


def report(args):
    if args.token_provenance or args.grant_provenance:
        return evidence_provenance(args)
    if args.token_freshness:
        return token_freshness(args)
    catalog_pins = {}
    audit_verifier = rounds.AuditVerifier()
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
        candidate = staging.verify(args, args.candidate, args.candidate_sha256)
        outer = staging.candidate_manifest(args.candidate, args.candidate_sha256)
        raw = rounds.file_bytes(args.candidate / 'candidate-diff.json', rounds.MAX_FILE,
                                outer['files']['candidate-diff.json'])
        candidate['changes'] = decode(raw)
    as_of = rounds.plain_date(new.plan['asOf'])
    dates = {}
    if args.previous_candidate:
        _, prior = staging.previous_review(args.previous_candidate, args.previous_candidate_sha256, new.receipt)
        dates = {app: rounds.plain_date(entry['reviewedValue']['source']['evidenceDate']) for app, entry in prior.items()}
    accepted = {row['appId'] for row in candidate['changes'] if row.get('decision') != 'carried'} if candidate else set()
    queue = [{'caseId': row['caseId'], 'state': row['state'], 'reason': row['reason'],
              'evidenceSha256': row['evidenceSha256'],
              'stagedInCandidate': row['field'] == 'SignInAudience' and row['appId'] in accepted,
              'eligibleClaimSha256': sorted(rounds.eligible_audience_claims(row, as_of, dates.get(row['appId'])))}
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


def queue_pairs(args):
    path, pin = args.pair_queue
    packet = decode(rounds.file_bytes(Path(path), rounds.MAX_FILE, pin))
    common = {'baseline', 'current', 'reviewQueue', 'meaning'}
    freshness = isinstance(packet, dict) and packet.get('format') == 'TokenForgeCatalogTokenFreshness'
    if freshness:
        filter_keys = {'reviewFilter'} if 'reviewFilter' in packet else set()
        rounds.validate_header(packet, 'TokenForgeCatalogTokenFreshness', common | {
            'asOf', 'staleAfterDays', 'statusChanges', 'matchingReviewItems', 'reviewLimit',
        } | filter_keys)
        if filter_keys and packet['reviewFilter'] != TOKEN_ONLY_FILTER:
            raise rounds.ReviewInputError('The saved freshness queue has an invalid review filter')
        matching, limit = packet['matchingReviewItems'], packet['reviewLimit']
        stale_days = packet['staleAfterDays']
        if type(stale_days) is not int or not 1 <= stale_days <= 3650:
            raise rounds.ReviewInputError('The saved freshness queue has an invalid stale threshold')
        source = 'tokenObservation'
    else:
        rounds.validate_header(packet, 'TokenForgeCatalogScopeGaps', common | {'scopeSupportChanges', 'queueSelection'})
        selection = packet['queueSelection']
        total, matching, limit = (selection[key] for key in ('totalPairs', 'matchingPairs', 'limit'))
        source = selection['source']
        if type(total) is not int or type(matching) is not int or total < matching or source not in (None, *KINDS):
            raise rounds.ReviewInputError('The saved scope-gap queue has inconsistent pair totals or selection')
    if (packet['baseline']['bundleSha256'] != args.baseline_sha256
            or packet['current']['bundleSha256'] != args.review_bundle_sha256):
        raise rounds.ReviewInputError('The saved queue belongs to different review rounds')
    rows = packet['reviewQueue']
    if (not isinstance(rows, list) or type(matching) is not int or matching < 0
            or (limit is not None and (type(limit) is not int or limit < 1))
            or len(rows) != (matching if limit is None else min(limit, matching))):
        raise rounds.ReviewInputError('The saved queue has inconsistent counts or selection')
    ranked = {}
    for row in rows:
        pair = row['appId'], row['resourceId']
        if not all(map(app_id_is_canonical, pair)):
            raise rounds.ReviewInputError('The saved queue contains an invalid app or resource ID')
        ranked[pair] = None
    if not freshness and len(ranked) != len(rows):
        raise rounds.ReviewInputError('The saved scope-gap queue contains a duplicate pair')
    pairs = list(ranked)[args.queue_offset:args.queue_offset + args.queue_limit]
    next_offset = args.queue_offset + len(pairs)
    metadata = {
        'sha256': pin, 'baselineBundleSha256': args.baseline_sha256, 'currentBundleSha256': args.review_bundle_sha256,
        'source': source, 'matchingPairs': matching, 'materializedPairs': len(ranked),
        'offset': args.queue_offset, 'limit': args.queue_limit,
        'nextOffset': next_offset if next_offset < len(ranked) else None,
    }
    if freshness:
        metadata.update(sourceFormat=packet['format'], asOf=rounds.plain_date(packet['asOf']).isoformat(),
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
    audit_verifier = rounds.AuditVerifier()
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
        raise rounds.ReviewInputError('Each timeline round must have a distinct bundle pin')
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
                    raise rounds.ReviewInputError('A token observation is missing its pinned scope export')
                observation = {'ObservedAt': token['ObservedAt'], 'Scopes': sorted(token['Scopes']),
                               'SignatureValidated': token['SignatureValidated']}
                add(pair, 'tokenObservation', observation, name, [{'path': location, 'sha256': source_hashes[location]}])
        # Filter before combining to avoid accumulating observations for other pairs.
        pair_captures = [([row for row in rows if (row['ClientAppId'], row['ResourceAppId']) in active], source)
                         for rows, source in captures]
        for pair, event, sources in rounds.audit_tool.grant_evidence(pair_captures):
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
            raise rounds.ReviewInputError('Saved refresh report queue caseId must be a string')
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
    parser.add_argument('--metadata-field', choices=rounds.audit_tool.FIELDS, help='Select one metadata field')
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
            print(rounds.encoded(pair_timeline(args)).decode('utf-8'), end='')
            return
        if args.metadata_coverage:
            packet = metadata_coverage(args)
        elif args.metadata_changes:
            packet = metadata_changes(args)
        elif args.saved_report:
            raw = rounds.file_bytes(args.saved_report, rounds.MAX_FILE, args.saved_report_sha256)
            packet = decode(raw)
            rounds.validate_header(packet, 'TokenForgeCatalogRefreshReport',
                                   {'asOf', 'baseline', 'current', 'delta', 'apps', 'pairs', 'review', 'scopeMeaning'})
        else:
            packet = report(args)
        if args.summary:
            packet = review_summary(packet)
        elif args.app_id:
            packet = exact_view(packet, args.app_id, args.resource_id)
        elif args.lookup:
            packet = batch_exact_views(packet, args.lookup)
        print(rounds.encoded(packet).decode('utf-8'), end='')
    except rounds.ReviewInputError as exc:
        parser.exit(1, f'error: {exc}\n')
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError):
        parser.exit(1, 'error: refresh inputs failed verification\n')


if __name__ == '__main__':
    main()
