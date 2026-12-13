#!/usr/bin/env python3
"""Build a private, offline audit of the verified clients in a pinned scope ledger."""

import argparse
from datetime import date
import hashlib
from html.parser import HTMLParser
from importlib import import_module
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit

from tokenforge_offline_catalog import (
    OfflineCatalog, SUPPLEMENTAL_SCOPE_PATH, WEEKLY_SCOPE_PATH, app_id_is_canonical,
    canonical, decode, regular_files,
)


build_report_with_catalog = import_module('Measure-TokenForgeVerifiedCoverage').build_report_with_catalog
grant_replay = import_module('Replay-TokenForgeGrantConsentAudit')
MICROSOFT_TABLE = 'https://learn.microsoft.com/en-us/power-platform/admin/apps-to-allow'
MAX_TABLE_BYTES = 2 * 1024 * 1024
MAX_CONFIGURATION_BYTES = 8 * 1024 * 1024
FIELDS = ('Name', 'Ownership', 'SignInAudience', 'PublicClient', 'RedirectUris', 'IdentifierUris')
METADATA_CLAIM_FIELDS = ('Name', 'PublicClient', 'RedirectUris', 'IdentifierUris')
AUDIENCES = ('AzureADMyOrg', 'AzureADMultipleOrgs', 'AzureADandPersonalMicrosoftAccount',
             'PersonalMicrosoftAccount')
CAPTURE_APP_ID = re.compile(r'(?<![\w-])[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?![\w-])')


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


def add_claim(fields, field, value, source, *, explicit_empty=False):
    if value is None or value == '' or (value == [] and not explicit_empty):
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


def catalog_configuration(verification, attrs):
    fields = {field: [] for field in FIELDS}
    source = {'kind': 'catalogVerification', 'path': 'applications.verified-evidence.json'}
    add_claim(fields, 'SignInAudience', verification.get('SignInAudience'), source)
    if attrs.get('Ownership') == 'VerifiedMicrosoftOwner':
        add_claim(fields, 'Ownership', 'Microsoft', source)
    for claim in attrs.get('SourceClaims') or []:
        source = {'kind': 'publishedCatalogClaim', 'path': 'applications.json',
                  'url': claim['Location'], 'label': claim['Evidence']}
        for field in METADATA_CLAIM_FIELDS:
            add_claim(fields, field, claim.get(field), source)
        if (attrs.get('Ownership') == 'PublishedMicrosoftOwner' and claim.get('OwnerTenantId')
                and claim['OwnerTenantId'] == attrs.get('OwnerTenantId')):
            add_claim(fields, 'Ownership', 'Microsoft', source)
    return fields


def pinned_configuration_bytes(path, digest):
    if not isinstance(digest, str) or not re.fullmatch(r'[a-f0-9]{64}', digest) or not path.is_file():
        raise ValueError('Configuration evidence requires a regular file and lowercase SHA-256')
    with path.open('rb') as stream:
        raw = stream.read(MAX_CONFIGURATION_BYTES + 1)
    if len(raw) > MAX_CONFIGURATION_BYTES or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f'Configuration evidence exceeds the limit or differs from its pin: {path.name}')
    return raw.decode('utf-8')


def read_configuration(path, digest, revision):
    manifest = decode(pinned_configuration_bytes(path, digest))
    if (manifest['format'] != 'TokenForgeReviewedConfigurationEvidence'
            or type(manifest['schemaVersion']) is not int or manifest['schemaVersion'] != 1
            or manifest['catalogCommit'] != revision
            or not isinstance(manifest['sources'], list) or not isinstance(manifest['claims'], list)):
        raise ValueError('Configuration review format or catalog pin is invalid')
    by_source = {}
    for item in manifest['claims']:
        app_id, field, value = (item[key] for key in ('appId', 'field', 'value'))
        location = item['locator']
        if (not app_id_is_canonical(app_id) or field not in FIELDS
                or not isinstance(location, str) or not location.strip()
                or value is None or value == '' or (value == [] and field not in ('RedirectUris', 'IdentifierUris'))
                or (field == 'SignInAudience' and value not in AUDIENCES)):
            raise ValueError('Invalid reviewed configuration claim')
        by_source.setdefault(item['sourceSha256'], []).append((app_id, field, value, location))

    sources = {}
    claims = {}
    for item in manifest['sources']:
        filename = item['file']
        if (not isinstance(filename, str) or Path(filename).name != filename
                or '\\' in filename or filename in ('.', '..')):
            raise ValueError('Configuration captures must be beside the review manifest')
        source_hash = item['sha256']
        if source_hash in sources:
            raise ValueError('Duplicate configuration capture digest')
        capture_path = path.parent / filename
        if capture_path.is_symlink():
            raise ValueError('Configuration captures must be regular local files')
        kind = item['kind']
        source = {'kind': kind, 'sha256': source_hash}
        if kind in ('publicDocumentation', 'publicDirectoryReadback'):
            address = item['url']
            url = urlsplit(address)
            if (url.scheme != 'https' or not url.hostname or url.username is not None
                    or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in address)
                    or '\\' in url.netloc or url.netloc.endswith(':') or url.port == 0):
                raise ValueError('Public configuration sources require an HTTPS URL')
            source['url'] = address
        elif kind != 'approvedDirectoryReadback' or 'url' in item:
            raise ValueError('Invalid configuration source kind')
        if kind.endswith('Readback') or 'evidenceDate' in item:
            day = item['evidenceDate']
            if not isinstance(day, str) or date.fromisoformat(day).isoformat() != day:
                raise ValueError('Configuration evidence dates must have YYYY-MM-DD form')
            source['evidenceDate'] = day
        if 'evidenceDateKind' in item:
            date_kind = item['evidenceDateKind']
            if date_kind not in ('observation', 'publication') or 'evidenceDate' not in source:
                raise ValueError('Configuration evidence date kind requires a dated observation or publication')
            source['evidenceDateKind'] = date_kind
        sources[source_hash] = source
        rows = by_source.pop(source_hash, ())
        raw = pinned_configuration_bytes(capture_path, source_hash).lower()
        expected = {row[0] for row in rows}
        for match in CAPTURE_APP_ID.finditer(raw):
            expected.discard(match[0])
            if not expected:
                break
        if expected:
            raise ValueError('Exact AppId is missing from its reviewed capture')
        for app_id, field, value, location in rows:
            claims.setdefault(app_id, []).append((field, value, {**source, 'locator': location}))
    if by_source:
        raise ValueError('Reviewed configuration claims reference an unlisted capture')
    return claims, {
        'kind': 'reviewedConfigurationEvidence', 'sha256': digest,
        'sources': [sources[key] for key in sorted(sources)],
    }


def read_approved_configuration(path, digest, revision):
    """Read minimized, operator-approved facts without a per-claim transcription."""
    document = decode(pinned_configuration_bytes(path, digest))
    if (document.keys() != {'format', 'schemaVersion', 'catalogCommit', 'records'}
            or document['format'] != 'TokenForgeApprovedConfigurationReadback'
            or type(document['schemaVersion']) is not int or document['schemaVersion'] != 1
            or document['catalogCommit'] != revision or not isinstance(document['records'], list)):
        raise ValueError('Invalid approved configuration readback or catalog pin')
    claims = {}
    seen = set()
    for row in document['records']:
        app_id, day, record_kind = (row[key] for key in ('appId', 'observedOn', 'recordKind'))
        supported = {'appId', 'observedOn', 'recordKind', 'signInAudience'}
        if record_kind == 'applicationRegistration':
            supported.add('identifierUris')
        elif record_kind != 'applicationBackedServicePrincipal':
            raise ValueError('Unsupported approved readback record kind')
        if (not app_id_is_canonical(app_id) or not isinstance(day, str)
                or date.fromisoformat(day).isoformat() != day or row.keys() - supported):
            raise ValueError('Invalid approved readback identity, date or field')
        normalized = canonical(row)
        if normalized in seen:
            raise ValueError('Duplicate approved readback record')
        seen.add(normalized)
        audience = row.get('signInAudience')
        if audience is not None and audience not in AUDIENCES:
            raise ValueError('Invalid approved readback signInAudience')
        identifiers = row.get('identifierUris')
        if identifiers is not None and (not isinstance(identifiers, list)
                or not all(isinstance(uri, str) and urlsplit(uri).scheme for uri in identifiers)):
            raise ValueError('Invalid approved readback identifierUris')
        source = {'kind': 'approvedDirectoryReadback', 'sha256': digest,
                  'recordKind': record_kind, 'evidenceDate': day, 'evidenceDateKind': 'observation'}
        app_claims = claims.setdefault(app_id, [])
        for key, field in (('signInAudience', 'SignInAudience'), ('identifierUris', 'IdentifierUris')):
            if row.get(key) is not None:
                app_claims.append((field, row[key], {**source, 'locator': key}))
    return claims, {'kind': 'approvedConfigurationReadback', 'sha256': digest}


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
    ledger, _, _ = _build_token_inventory_with_catalog(catalog)
    return ledger


def _build_token_inventory_with_catalog(catalog):
    paths = sorted(path for path in regular_files(catalog)
                   if WEEKLY_SCOPE_PATH.fullmatch(path) or SUPPLEMENTAL_SCOPE_PATH.fullmatch(path))
    ledger, verified, evidence = build_report_with_catalog(catalog, paths, ())
    if ledger['scopeExports']['selection'] != 'complete':
        raise ValueError('A complete pinned scope inventory is required')
    return ledger, verified, evidence


def build_audit(catalog, additional_apps, additional_source, consent=(), consent_source=None,
                configuration=None, configuration_sources=(), retained_configuration=None, *, consent_captures=(),
                include_grant_only_pairs=False):
    return _build_audit_from_inventory(
        _build_token_inventory_with_catalog(catalog), additional_apps, additional_source, consent, consent_source,
        configuration, configuration_sources, retained_configuration, consent_captures=consent_captures,
        include_grant_only_pairs=include_grant_only_pairs,
    )


def _build_audit_from_inventory(inventory, additional_apps, additional_source, consent, consent_source,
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog-repo', type=Path, default=Path('.'))
    parser.add_argument('--catalog-commit', required=True)
    parser.add_argument('--microsoft-first-party-table', type=Path)
    parser.add_argument('--microsoft-table-sha256')
    parser.add_argument('--approved-grant-audit', type=Path,
                        help='Local operator-approved, minimized schema v2 audit from one tenant')
    parser.add_argument('--include-grant-only-pairs', action='store_true',
                        help='Produce a schema v2 audit including verified pairs with only reviewed grant evidence')
    parser.add_argument('--reviewed-configuration', type=Path,
                        help='Local exact-AppId claim review referencing hash-pinned captures')
    parser.add_argument('--reviewed-configuration-sha256')
    parser.add_argument('--approved-configuration-readback', type=Path,
                        help='Local approved minimized registration or service-principal readback')
    parser.add_argument('--approved-configuration-readback-sha256')
    args = parser.parse_args()
    if bool(args.microsoft_first_party_table) != bool(args.microsoft_table_sha256):
        parser.error('Supply the Microsoft Learn capture and its independently recorded SHA-256 together')
    if bool(args.reviewed_configuration) != bool(args.reviewed_configuration_sha256):
        parser.error('Supply the reviewed configuration manifest and its independently recorded SHA-256 together')
    if bool(args.approved_configuration_readback) != bool(args.approved_configuration_readback_sha256):
        parser.error('Supply the approved configuration readback and its independently recorded SHA-256 together')
    try:
        catalog = OfflineCatalog(args.catalog_repo, args.catalog_commit)
        apps = {}
        source = None
        if args.microsoft_first_party_table:
            apps = microsoft_apps(args.microsoft_first_party_table, args.microsoft_table_sha256)
            source = {'kind': 'microsoftFirstPartyTable', 'url': MICROSOFT_TABLE,
                      'sha256': args.microsoft_table_sha256}
        consent, consent_source = read_consent(args.approved_grant_audit) if args.approved_grant_audit else ((), None)
        configuration, configuration_sources = {}, []
        if args.reviewed_configuration:
            configuration, metadata_source = read_configuration(
                args.reviewed_configuration, args.reviewed_configuration_sha256, args.catalog_commit)
            configuration_sources.append(metadata_source)
        if args.approved_configuration_readback:
            readback, readback_source = read_approved_configuration(args.approved_configuration_readback,
                args.approved_configuration_readback_sha256, args.catalog_commit)
            configuration_sources.append(readback_source)
            for app_id, claims in readback.items():
                configuration.setdefault(app_id, []).extend(claims)
        report = build_audit(catalog, apps, source, consent, consent_source, configuration, configuration_sources,
                             include_grant_only_pairs=args.include_grant_only_pairs)
        print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f'error: {exc}\n')


if __name__ == '__main__':
    main()
