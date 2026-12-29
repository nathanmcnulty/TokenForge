"""Shared validation and observation history for local public catalog snapshots."""

from collections import Counter, defaultdict
from datetime import date
import re
from uuid import UUID

from tokenforge_lib import catalog_diff
from tokenforge_lib.json_io import decode_json, sha256_bytes
from tokenforge_offline_catalog import OfflineCatalog, bound_audience_review, claim_ledger, utc_timestamp

SOURCE_REFS = {
    'roadtools': ('dirkjanm/ROADtools', 'master', 'roadtx/roadtools/roadtx/firstpartyscopes.json'),
    'microsoftApps': ('merill/microsoft-info', 'main', '_info/MicrosoftApps.json'),
    'resources': ('f-bader/entrascopes.com', 'main', 'resources.json'),
}


def source_url(name, revision=None):
    repo, branch, path = SOURCE_REFS[name]
    ref = branch if revision is None else revision
    return f'https://raw.githubusercontent.com/{repo}/{ref}/{path}'


SOURCES = {name: source_url(name) for name in SOURCE_REFS}
LOCATIONS = {url: name for name, url in SOURCES.items()}

# Full, canonical commit URLs identify a source independently of the rolling snapshot.
REVISION_URLS = {name: re.compile(re.escape(source_url(name, 'REF')).replace('REF', '([0-9a-f]{40})'))
                 for name in SOURCE_REFS}


def claim_source(location, locations=LOCATIONS):
    if isinstance(location, str):
        for name, pattern in REVISION_URLS.items():
            match = pattern.fullmatch(location)
            if match and match[1] != '0' * 40:
                return name, match[1]
    return locations.get(location, 'Other'), ''


CATALOG_FILES = (
    'applications.json',
    'applications.non-verified.json',
    'applications.verified-evidence.json',
)
CATALOG_CONTRACTS = (
    ('TokenForgeApplicationMetadata', 2),
    ('TokenForgeNonVerifiedApplications', 1),
    ('TokenForgeVerifiedApplicationEvidence', 1),
)
MAX_SNAPSHOT_BYTES = 128 * 1024 * 1024
MAX_SNAPSHOT_DEPTH = 64


def validate_depth(value, depth=1):
    if depth > MAX_SNAPSHOT_DEPTH:
        raise ValueError('Catalog JSON exceeds the native reader depth limit')
    children = value.values() if isinstance(value, dict) else value
    for child in children:
        if isinstance(child, (dict, list)):
            validate_depth(child, depth + 1)


def nullable_field(row, name, expected_type):
    value = row.get(name)
    if value is not None and type(value) is not expected_type:
        raise ValueError(f'Invalid {name} field')
    if isinstance(value, str):
        value.encode('utf-8', errors='strict')
    return value


def validate_observation(observation, *, verified):
    if not isinstance(observation, dict):
        raise ValueError('Evidence must be an object')
    for field in ('EvidenceSource', 'ObservedAtUtc'):
        value = nullable_field(observation, field, str)
        if verified and (value is None or not value.strip()):
            raise ValueError(f'Verified evidence requires nonempty {field}')
    nullable_field(observation, 'OwnerOutsideTargetTenant', bool)
    for field in ('Result', 'GraphErrorCode', 'ServicePrincipalType'):
        nullable_field(observation, field, str)


def validate_application(app_id, application):
    if not isinstance(application, dict):
        raise ValueError('Catalog application must be an object')
    record_id = application.get('AppId')
    if not isinstance(record_id, str) or record_id.lower() != app_id:
        raise ValueError('Catalog AppId mismatch')
    records = application.get('Records')
    if not isinstance(records, dict):
        raise ValueError('Catalog application Records must be an object')
    for record in records.values():
        attributes = record.get('Attributes') if isinstance(record, dict) else None
        if not isinstance(attributes, dict):
            raise ValueError('Catalog record Attributes must be an object')
        nullable_field(record, 'LastSeenAt', str)
        for conflict in nullable_field(attributes, 'MetadataConflicts', list) or ():
            if (not isinstance(conflict, dict) or not isinstance(conflict.get('Field'), str)
                    or not isinstance(conflict.get('Values'), list)):
                raise ValueError('Invalid MetadataConflicts entry')
        for claim in nullable_field(attributes, 'SourceClaims', list) or ():
            if not isinstance(claim, dict):
                raise ValueError('SourceClaims entries must be objects')
            nullable_field(claim, 'Name', str)
            nullable_field(claim, 'SourceName', str)
            for grant in nullable_field(claim, 'Grants', list) or ():
                if not isinstance(grant, dict):
                    raise ValueError('Grants entries must be objects')
                nullable_field(grant, 'ResourceId', str)
                for scope in nullable_field(grant, 'Scopes', list) or ():
                    if scope is not None:
                        if not isinstance(scope, str):
                            raise ValueError('Scopes entries must be strings or null')
                        scope.encode('utf-8', errors='strict')


def validate_applications(applications, *, verified):
    for app_id, row in applications.items():
        try:
            if verified:
                validate_application(app_id, row)
            else:
                if not isinstance(row, dict):
                    raise ValueError('Non-verified application must be an object')
                validate_application(app_id, row.get('CatalogRecord'))
                nullable_field(row, 'Disposition', str)
                nullable_field(row, 'Reason', str)
                observation = nullable_field(row, 'Evidence', dict)
                if observation is not None:
                    validate_observation(observation, verified=False)
        except ValueError as exc:
            raise ValueError(f'{app_id}: {exc}') from exc


class PublicCatalogReview(OfflineCatalog):
    def snapshot(self):
        documents = []
        hashes = {}
        for name, (format_name, version) in zip(CATALOG_FILES, CATALOG_CONTRACTS):
            entry = self._read('ls-tree', self.commit, '--', name).split()
            if len(entry) != 4 or entry[:2] != [b'100644', b'blob']:
                raise ValueError(f'{name} must be a regular, non-executable file')
            content = self._read('cat-file', 'blob', self.commit + ':' + name)
            if len(content) > MAX_SNAPSHOT_BYTES:
                raise ValueError(f'{name} exceeds the native reader size limit')
            try:
                document = decode_json(content, encoding='utf-8-sig')
            except (ValueError, RecursionError) as exc:
                raise ValueError(f'{name} contains invalid catalog JSON') from exc
            if (not isinstance(document, dict) or document.get('Format') != format_name
                    or type(document.get('SchemaVersion')) is not int or document['SchemaVersion'] != version
                    or not isinstance(document.get('Applications'), dict)):
                raise ValueError(f'{name} has an unsupported catalog format')
            validate_depth(document)
            documents.append(document)
            hashes[name] = sha256_bytes(content)

        verified, non_verified, evidence = (document['Applications'] for document in documents)
        self.app_ids(verified, non_verified)
        if verified.keys() != evidence.keys():
            raise ValueError('Verified application IDs must exactly match verified evidence IDs')
        validate_applications(verified, verified=True)
        validate_applications(non_verified, verified=False)
        for app_id, observation in evidence.items():
            try:
                validate_observation(observation, verified=True)
            except ValueError as exc:
                raise ValueError(f'{app_id}: {exc}') from exc
        return documents, hashes


def load_quality_snapshot(repo, commit):
    documents, hashes = PublicCatalogReview(repo, commit).snapshot()
    verified, excluded, _ = (doc['Applications'] for doc in documents)
    ledger = claim_ledger(verified, excluded)
    stamps = catalog_diff.pinned_sources(documents[1])
    catalog_diff.validate_additions(stamps['microsoftApps'], ledger)
    return documents, hashes, ledger, stamps


CLAIM_FIELDS = ('Name', 'OwnerTenantId', 'PublicClient', 'IsResourceCandidate')
EVIDENCE_FIELDS = ('OwnerOutsideTargetTenant', 'SignInAudience')
AUDIENCES = ('AzureADMyOrg', 'AzureADMultipleOrgs', 'AzureADandPersonalMicrosoftAccount',
             'PersonalMicrosoftAccount')


def revision_counts(ledger):
    """Count current AppIds once per explicit location, outside baseline totals."""
    counts = defaultdict(Counter)
    for claims in ledger.values():
        for name, revision in {claim_source(c.get('Location')) for c in claims or []}:
            if revision:
                counts[name][revision] += 1
    return counts


def source_counts(stamp, ledger):
    expected = stamp.get('currentIdCount')
    if expected is not None and (type(expected) is not int or expected < 0):
        raise ValueError('Invalid source count')
    retained = sum(app not in stamp['additions'] and any(c.get('Location') == stamp['url'] for c in claims or [])
                   for app, claims in ledger.items())
    return expected, retained


def observation(value):
    if value is None:
        return None
    if isinstance(value, str) and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', value):
        return date.fromisoformat(value).isoformat()
    return utc_timestamp(value) + 'Z'


def expand_as_of(value):
    when = observation(value)
    return when + 'T23:59:59.9999999Z' if len(when) == 10 else when


def freshness(when, as_of, days):
    if when is None:
        return 'Unknown'
    if when > as_of:
        return 'Future'
    age = date.fromisoformat(as_of[:10]) - date.fromisoformat(when[:10])
    return 'Fresh' if age.days <= days else 'Stale'


def fact(field, value, app):
    if value is None:
        return None
    if field in ('PublicClient', 'IsResourceCandidate', 'OwnerOutsideTargetTenant'):
        if type(value) is not bool:
            raise ValueError('Invalid flag')
        return value
    if not isinstance(value, str):
        raise ValueError('Invalid text')
    if not value.strip():
        return None
    if field == 'Name':
        try:
            if UUID(value.strip()) == UUID(app):
                return None
        except ValueError:
            pass
    if field == 'OwnerTenantId':
        owner = UUID(value)
        return str(owner) if owner.int else None
    if field == 'SignInAudience' and value not in AUDIENCES:
        raise ValueError('Invalid audience')
    return value


class History:
    """Group explicit facts by observation time, never by commit or ingestion time."""

    def __init__(self, *, track_claims=False):
        self.facts = defaultdict(lambda: defaultdict(lambda: defaultdict(set)))
        self.claims = defaultdict(list) if track_claims else None
        self.partitions = {}

    def add(self, app, field, value, when, version, source, *, revision='', claim_origin=None):
        value = fact(field, value, app)
        if value is None:
            return False
        # Unknown dates can support disagreement inside one payload only.
        key = (when or '', '' if when else version)
        self.facts[app, field][key][value].add((version, source, revision))
        if self.claims is not None and claim_origin is not None:
            self.claims[app, field, value, version, source, revision].append(claim_origin)
        return True

    def summarize(self, as_of, days):
        timelines = []
        conflicts = Counter()
        for (app, field), groups in sorted(self.facts.items()):
            if len({value for variants in groups.values() for value in variants}) < 2:
                continue
            labels = {}
            events = []
            for (when, _), variants in sorted(groups.items()):
                if len(variants) > 1:
                    conflicts[field] += 1
                # Opaque labels are scoped to one app and field. No value hashes.
                observations = []
                for value, origins in sorted(variants.items(), key=lambda pair: sorted(pair[1])):
                    observations.append({'variant': labels.setdefault(value, len(labels) + 1),
                                         'origins': [dict(version=v, source=s, **({'revision': r} if r else {}))
                                                     for v, s, r in sorted(origins)]})
                events.append({'observedAt': when or None, 'freshness': freshness(when or None, as_of, days),
                               'conflict': len(variants) > 1,
                               'observations': observations})
            timelines.append({'appId': app, 'field': field, 'events': events})
        return {'conflictCount': sum(conflicts.values()), 'conflictsByField': dict(conflicts),
                'differingFacts': timelines}


def discovery_history(history, app, record, ref, locations):
    previous = record.get('PreviousVersions', [])
    if not isinstance(previous, list):
        raise ValueError('Invalid history')

    def observe(payload, version, first_key):
        when = observation(payload.get('LastSeenAt'))
        first = observation(payload.get(first_key))
        if first and when and first > when:
            raise ValueError('Reversed observation interval')
        attrs = payload['Attributes']
        if attrs.get('AppId', app).lower() != app:
            raise ValueError('Mismatched discovery record')
        claims = attrs.get('SourceClaims')
        if claims is None:
            claims = []
        if not isinstance(claims, list):
            raise ValueError('Invalid source claims')
        present = set()
        for index, claim in enumerate(claims):
            source, revision = claim_source(claim.get('Location'), locations)
            for field in CLAIM_FIELDS:
                if history.add(app, field, claim.get(field), when, version, source,
                               revision=revision, claim_origin=(index, claim)):
                    present.add(field)
        return when, present

    for index, payload in enumerate(previous):
        observe(payload, f'{ref}/previous/{index}', 'FirstSeenAt')
    when, present = observe(record, ref + '/current', 'CurrentVersionFirstSeenAt')
    return when, present, len(previous)


def evidence_history(history, app, evidence, ref):
    when = observation(evidence.get('ObservedAtUtc'))
    present = set()
    if history.add(app, 'OwnerOutsideTargetTenant', evidence.get('OwnerOutsideTargetTenant'),
                   when, ref + '/evidence', 'Evidence'):
        present.add('OwnerOutsideTargetTenant')
    reviews = evidence.get('SignInAudienceReviewHistory', [])
    if not isinstance(reviews, list):
        raise ValueError('Invalid audience history')
    for index, entry in enumerate(reviews):
        history.add(app, 'SignInAudience', entry['Value'], observation(entry['Review']['ObservedOn']),
                    f'{ref}/audience/{index}', 'AudienceReview')
    review = bound_audience_review(app, evidence)
    audience_date = observation(review['ObservedOn']) if review is not None else None
    if history.add(app, 'SignInAudience', evidence.get('SignInAudience'), audience_date,
                   ref + '/audience', 'AudienceReview' if audience_date else 'Evidence'):
        present.add('SignInAudience')
    elif review is not None:
        raise ValueError('Audience review without a value')
    return when, audience_date, present
