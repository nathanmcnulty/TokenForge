"""Read pinned configuration captures and summarize app metadata claims."""

import hashlib
import re
from datetime import date
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from tokenforge_offline_catalog import app_id_is_canonical, canonical, decode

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
