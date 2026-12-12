#!/usr/bin/env python3
"""Build a private, offline audit of the verified clients in a pinned scope ledger."""

import argparse
import hashlib
from html.parser import HTMLParser
from importlib import import_module
import json
from pathlib import Path
import re
import subprocess

from tokenforge_offline_catalog import (
    OfflineCatalog, SUPPLEMENTAL_SCOPE_PATH, WEEKLY_SCOPE_PATH, app_id_is_canonical,
    canonical, decode, regular_files,
)


build_coverage = import_module('Measure-TokenForgeVerifiedCoverage').build_report
grant_replay = import_module('Replay-TokenForgeGrantConsentAudit')
MICROSOFT_TABLE = 'https://learn.microsoft.com/en-us/power-platform/admin/apps-to-allow'
MAX_TABLE_BYTES = 2 * 1024 * 1024
FIELDS = ('Name', 'Ownership', 'SignInAudience', 'PublicClient', 'RedirectUris', 'IdentifierUris')
METADATA_CLAIM_FIELDS = ('Name', 'PublicClient', 'RedirectUris', 'IdentifierUris')


class FirstPartyTable(HTMLParser):
    """Read the app ID and name table without treating markup or page prose as data."""

    def __init__(self):
        super().__init__()
        self.tables = []
        self.table = self.row = self.cell = None

    def handle_starttag(self, tag, attrs):
        if tag == 'table':
            self.table = []
        elif self.table is not None and tag == 'tr':
            self.row = []
        elif self.row is not None and tag in ('th', 'td'):
            self.cell = []

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag):
        if tag in ('th', 'td') and self.cell is not None:
            self.row.append(' '.join(''.join(self.cell).split()))
            self.cell = None
        elif tag == 'tr' and self.row is not None:
            self.table.append(self.row)
            self.row = None
        elif tag == 'table' and self.table is not None:
            self.tables.append(self.table)
            self.table = None


def microsoft_apps(path, expected_sha256):
    if not re.fullmatch(r'[a-f0-9]{64}', expected_sha256):
        raise ValueError('Expected a lowercase SHA-256 for the Microsoft Learn capture')
    if not path.is_file():
        raise ValueError('The Microsoft Learn capture must be a regular file')
    with path.open('rb') as source:
        raw = source.read(MAX_TABLE_BYTES + 1)
    if len(raw) > MAX_TABLE_BYTES or hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError('Microsoft Learn capture exceeds the limit or differs from its pin')
    parser = FirstPartyTable()
    parser.feed(raw.decode('utf-8'))
    parser.close()
    tables = [table[1:] for table in parser.tables if table[:1] == [['Application ID', 'Application name']]]
    if len(tables) != 1 or not tables[0]:
        raise ValueError('Expected one Microsoft Learn first-party app table')
    apps = {}
    for app_id, name in tables[0]:
        if not app_id_is_canonical(app_id.lower()) or not name:
            raise ValueError('Invalid Microsoft Learn app identity')
        apps.setdefault(app_id.lower(), set()).add(name)
    return apps


def add_claim(fields, field, value, source):
    if value is None or value == '' or value == []:
        return
    if field in ('RedirectUris', 'IdentifierUris'):
        if not isinstance(value, list) or not all(isinstance(uri, str) and uri for uri in value):
            raise ValueError(f'Invalid {field} claim')
        value = sorted(set(value))
    elif field == 'PublicClient':
        if type(value) is not bool:
            raise ValueError('Invalid PublicClient claim')
    elif not isinstance(value, str) or not value.strip():
        raise ValueError(f'Invalid {field} claim')
    fields[field].append({'value': value, 'source': source})


def describe(fields):
    result = {}
    for field, candidates in fields.items():
        claims = {canonical(claim): claim for claim in candidates}
        values = {canonical(claim['value']) for claim in claims.values()}
        result[field] = {
            'status': 'unknown' if not values else 'observed' if len(values) == 1 else 'conflicting',
            'claims': [claims[key] for key in sorted(claims)],
        }
    return result


def count_fields(clients, phase):
    return {field: {
        status: sum(client[phase][field]['status'] == status for client in clients)
        for status in ('unknown', 'observed', 'conflicting')
    } for field in FIELDS}


def read_consent(path):
    if not path.is_file():
        raise ValueError('The approved grant audit must be a regular file')
    with path.open('rb') as stream:
        raw = stream.read(grant_replay.MAX_BYTES + 1)
    if len(raw) > grant_replay.MAX_BYTES:
        raise ValueError('Approved grant audit exceeds the input limit')
    result = grant_replay.replay(decode(raw.decode('utf-8')))
    if result['SchemaVersion'] != 2:
        raise ValueError('Approved grant audit must use minimized schema v2')
    return result['Observations'], {
        'kind': 'operatorReviewedTenantGrantAudit',
        'sha256': hashlib.sha256(raw).hexdigest(),
    }


def build_audit(catalog, additional_apps, additional_source, consent=(), consent_source=None):
    paths = sorted(path for path in regular_files(catalog)
                   if WEEKLY_SCOPE_PATH.fullmatch(path) or SUPPLEMENTAL_SCOPE_PATH.fullmatch(path))
    ledger = build_coverage(catalog, paths, ())
    scope = ledger['scopeExports']
    if scope['selection'] != 'complete':
        raise ValueError('A complete pinned scope inventory is required')
    verified = catalog.partition(True)['Applications']
    evidence = catalog.verified_evidence()
    pairs = {}
    for row in scope['observations']:
        pairs.setdefault((row['ClientId'], row['ResourceId']), []).append(row)

    consent_by_pair = {}
    for row in consent:
        pair = row['ClientAppId'], row['ResourceAppId']
        if pair in pairs:
            minimal = {key: row[key] for key in ('ObservedAt', 'Activity', 'ScopesBefore', 'ScopesAfter',
                                                 'AddedScopes', 'RemovedScopes')}
            consent_by_pair.setdefault(pair, []).append({**minimal, 'source': consent_source})

    clients = []
    declared = {}
    for app_id in sorted({key[0] for key in pairs}):
        fields = {field: [] for field in FIELDS}
        verification = evidence[app_id]
        attrs = verified[app_id]['Records']['Discovery///']['Attributes']
        add_claim(fields, 'SignInAudience', verification.get('SignInAudience'), {
            'kind': 'catalogVerification', 'path': 'applications.verified-evidence.json',
        })
        for claim in attrs.get('SourceClaims') or []:
            source = {'kind': 'publishedCatalogClaim', 'path': 'applications.json',
                      'url': claim['Location'], 'label': claim['Evidence']}
            for field in METADATA_CLAIM_FIELDS:
                add_claim(fields, field, claim.get(field), source)
            if (attrs.get('Ownership') == 'PublishedMicrosoftOwner' and claim.get('OwnerTenantId')
                    and claim['OwnerTenantId'] == attrs.get('OwnerTenantId')):
                add_claim(fields, 'Ownership', 'Microsoft', source)
            for grant in claim.get('Grants') or []:
                pair = (app_id, grant['ResourceId'])
                if pair in pairs:
                    declared.setdefault(pair, []).append({'scopes': grant['Scopes'], 'source': source})
        if attrs.get('Ownership') == 'VerifiedMicrosoftOwner':
            add_claim(fields, 'Ownership', 'Microsoft', {
                'kind': 'catalogVerification', 'path': 'applications.verified-evidence.json',
            })
        before = describe(fields)
        for name in sorted(additional_apps.get(app_id, ())):
            add_claim(fields, 'Name', name, additional_source)
            add_claim(fields, 'Ownership', 'Microsoft', additional_source)
        clients.append({'AppId': app_id, 'catalogVerification': verification,
                        'before': before, 'after': describe(fields)})

    before = count_fields(clients, 'before')
    after = count_fields(clients, 'after')
    return {
        'format': 'TokenForgeObservedClientAudit', 'schemaVersion': 1,
        'catalog': ledger['catalog'],
        'scopeSources': scope['sources'],
        'additionalSources': [source for source in (additional_source, consent_source) if source],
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
            'pairsWithTokenScopeEvidence': {'before': len(pairs), 'after': len(pairs), 'gained': 0},
            'pairsWithPublishedPermissionClaims': len(declared),
            'pairsWithTenantConsentEvidence': {'before': 0, 'after': len(consent_by_pair),
                                               'gained': len(consent_by_pair)},
        },
        'disclaimer': scope['disclaimer'],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, default=Path('.'))
    parser.add_argument('--catalog-commit', required=True)
    parser.add_argument('--microsoft-first-party-table', type=Path)
    parser.add_argument('--microsoft-table-sha256')
    parser.add_argument('--approved-grant-audit', type=Path,
                        help='Local operator-approved, minimized schema v2 audit from one tenant')
    args = parser.parse_args()
    if bool(args.microsoft_first_party_table) != bool(args.microsoft_table_sha256):
        parser.error('Supply the Microsoft Learn capture and its independently recorded SHA-256 together')
    try:
        catalog = OfflineCatalog(args.catalog_repo, args.catalog_commit)
        apps = {}
        source = None
        if args.microsoft_first_party_table:
            apps = microsoft_apps(args.microsoft_first_party_table, args.microsoft_table_sha256)
            source = {'kind': 'microsoftFirstPartyTable', 'url': MICROSOFT_TABLE,
                      'sha256': args.microsoft_table_sha256}
        consent, consent_source = read_consent(args.approved_grant_audit) if args.approved_grant_audit else ((), None)
        report = build_audit(catalog, apps, source, consent, consent_source)
        print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f'error: {exc}\n')


if __name__ == '__main__':
    main()
