#!/usr/bin/env python3
"""Report what each evidence source adds to two pinned offline review rounds."""

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path
import subprocess

from tokenforge_offline_catalog import CATALOG_PATHS, canonical, decode, OfflineCatalog, read_blob

rounds = import_module('Run-TokenForgeCatalogReview')
staging = import_module('Stage-TokenForgeCatalogAudienceReview')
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


def scope_state():
    return {'known': False, 'values': set()}


def summarize(scopes):
    return sorted(scopes['values']) if scopes['known'] else None


def accumulate(scopes, values):
    if values is not None:
        scopes['values'].update(values)
        scopes['known'] = True


def round_coverage(repo, path, pin):
    receipt, audit, cases = rounds.verify_bundle(path, pin)
    files = receipt['files']
    catalog = OfflineCatalog(repo, receipt['catalogCommit'])
    for name in CATALOG_PATHS:
        if read_blob(catalog, name)[1]['sha256'] != files[f'snapshot/{name}']:
            raise rounds.ReviewInputError('The review snapshot differs from the pinned catalog')
    plan = decode(rounds.file_bytes(path / 'plan.json', rounds.MAX_RECEIPT, files['plan.json']))
    pairs = defaultdict(lambda: {kind: scope_state() | {'rows': []} for kind in KINDS})
    clients = catalog.partition(True)['Applications']
    if clients.keys() != set(audit['catalog']['verifiedIds']):
        raise rounds.ReviewInputError('Verified AppIds differ from the audit denominator')

    def add(pair, kind, record, *scope_lists):
        if pair[0] not in clients or pair[1] not in clients:
            excluded[kind] += 1
            return
        source = pairs[pair][kind]
        source['rows'].append(rounds.digest(canonical(record)))
        for scopes in scope_lists:
            accumulate(source, scopes)

    excluded = {kind: 0 for kind in KINDS}
    excluded['tokenObservation'] = audit['coverage']['excludedObservations']
    for pair in audit['pairs']:
        key = pair['AppId'], pair['ResourceId']
        for row in pair['tokenScopeObservations']:
            add(key, 'tokenObservation', row, row['Scopes'])
    attributes = {app: entry.get('Records', {}).get('Discovery///', {}).get('Attributes', {})
                  for app, entry in clients.items()}
    for app, attrs in attributes.items():
        for claim in attrs.get('SourceClaims') or ():
            for grant in claim.get('Grants') or ():
                add((app, grant['ResourceId']), 'publishedPermissionClaim',
                    {'grant': grant, 'source': claim['Location'], 'label': claim['Evidence']}, grant['Scopes'])
    grant_input = plan['inputs'].get('approvedGrantAudit')
    if grant_input:
        name = f'inputs/{grant_input["file"]}'
        if files.get(name) != grant_input['sha256']:
            raise rounds.ReviewInputError('The directory grant input differs from the plan')
        events, _ = rounds.audit_tool.read_consent(path / name)
        for row in events:
            key = row['ClientAppId'], row['ResourceAppId']
            minimal = {name: value for name, value in row.items() if name != 'GrantId'}
            add(key, 'directoryGrantEvent', minimal, row['ScopesBefore'], row['ScopesAfter'])

    audited_fields = {client['AppId']: client['after'] for client in audit['clients']}
    verification = catalog.verified_evidence()
    by_pair = {pair: {kind: {'records': len(item['rows']), 'scopes': summarize(item),
                            'evidenceSha256': rounds.digest(canonical(sorted(item['rows']))) if item['rows'] else None}
                      for kind, item in sources.items()}
               for pair, sources in sorted(pairs.items())}
    by_app = defaultdict(list)
    for app, resource in by_pair:
        by_app[app].append(resource)
    apps = {}
    for app in sorted(clients):
        fields = audited_fields.get(app)
        if fields is None:
            fields = rounds.audit_tool.describe(rounds.audit_tool.catalog_configuration(verification[app], attributes[app]))
        apps[app] = {'appId': app, 'metadataBasis': 'reviewAudit' if app in audited_fields else 'publishedCatalog',
                     'metadataFields': {field: value['status'] for field, value in fields.items()},
                     'resources': by_app[app]}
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
        'reviewAuditedApps': len(audited_fields), 'directoryGrantInputSupplied': grant_input is not None,
        'metadataFields': {field: dict(Counter(app['metadataFields'][field] for app in apps.values()))
                           for field in rounds.audit_tool.FIELDS},
        'bySource': per_source,
    }
    comparison = decode(rounds.file_bytes(path / 'comparison.json', rounds.MAX_FILE, files['comparison.json']))
    return RoundCoverage(receipt, plan, cases, comparison, apps, by_pair, stats)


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


def report(args):
    old = round_coverage(args.catalog_repo, args.baseline, args.baseline_sha256)
    new = round_coverage(args.catalog_repo, args.review_bundle, args.review_bundle_sha256)
    if (new.receipt['previousBundleSha256'] != args.baseline_sha256
            or new.receipt['files']['baseline.json'] != old.receipt['files']['audit.json']):
        raise rounds.ReviewInputError('The current round must directly follow the pinned baseline round')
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
    accepted = {row['appId'] for row in candidate['changes']} if candidate else set()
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, default=Path('.'))
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--baseline-sha256', required=True)
    parser.add_argument('--review-bundle', type=Path, required=True)
    parser.add_argument('--review-bundle-sha256', required=True)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--candidate-sha256')
    parser.add_argument('--previous-candidate', type=Path)
    parser.add_argument('--previous-candidate-sha256')
    args = parser.parse_args()
    if (bool(args.candidate) != bool(args.candidate_sha256)
            or bool(args.previous_candidate) != bool(args.previous_candidate_sha256)):
        parser.error('Supply independent pins for both optional candidate paths')
    try:
        print(rounds.encoded(report(args)).decode('utf-8'), end='')
    except rounds.ReviewInputError as exc:
        parser.exit(1, f'error: {exc}\n')
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError):
        parser.exit(1, 'error: refresh inputs failed verification\n')


if __name__ == '__main__':
    main()
