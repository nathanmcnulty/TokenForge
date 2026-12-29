"""Admit bounded EntraDocs additions from verified source comparisons."""

import hashlib
import re
import unicodedata

from tokenforge_catalog_candidate import compact_json
from tokenforge_lib.catalog_quality import SOURCES as SOURCE_URLS

CLAIM_FIELDS = {'Evidence', 'Location', 'SourceName', 'Name', 'IsResourceCandidate'}
MAX_ADDITIONS = 25
UNSAFE_NAME = re.compile(r'[\x00-\x1f\x7f]|bearer\s|eyJ[A-Za-z0-9_-]{16}|'
                         r'-----BEGIN .*PRIVATE KEY|access_token|refresh_token|client_secret|ESTSAUTH|'
                         r'[?&](?:code|token|assertion|sig|key|password)=|[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}',
                         re.IGNORECASE)


def candidate_row(app_id, evidence):
    if len(evidence) != 1:
        return None
    source = evidence[0]
    official_url = SOURCE_URLS['microsoftApps']
    claims = source['currentClaims']
    if source['source'] != 'microsoftApps' or source['url'] != official_url or len(claims) != 1:
        return None
    claim = claims[0]
    if (claim.keys() != CLAIM_FIELDS or claim['Evidence'] != 'PublishedEntraDocs'
            or claim['Location'] != official_url or claim['SourceName'] != official_url
            or type(claim['IsResourceCandidate']) is not bool):
        return None
    name = claim['Name']
    if (not isinstance(name, str) or len(name) > 256 or UNSAFE_NAME.search(name)
            or any(unicodedata.category(c) in {'Cc', 'Cf', 'Cs', 'Zl', 'Zp'}
                   or c in '\u034f\u115f\u1160\u2800\u3164\uffa0' for c in name)
            or not any(unicodedata.category(c)[0] in 'LNPS' for c in name)):
        return None
    when = source['checkedAt']
    origins = [{'Name': claim['SourceName'], 'Location': claim['Location'], 'Evidence': claim['Evidence']}]
    attrs = {'AppId': app_id, 'Name': name, 'Ownership': 'Unverified',
             'IsResourceCandidate': claim['IsResourceCandidate'], 'SourceClaims': claims, 'MetadataConflicts': []}
    discovery = {'Kind': 'Discovery', 'FirstSeenAt': when, 'LastSeenAt': when,
                 'CurrentVersionFirstSeenAt': when, 'PresentInLatestRun': True,
                 'Attributes': attrs, 'Sources': origins, 'PreviousVersions': [],
                 'ContentSha256': hashlib.sha256(compact_json({'Attributes': attrs, 'Sources': origins})).hexdigest()}
    return {'Disposition': 'Pending', 'Reason': 'Public EntraDocs discovery; ownership unverified',
            'CatalogRecord': {'AppId': app_id, 'FirstSeenAt': when, 'LastSeenAt': when,
                              'Records': {'Discovery///': discovery}},
            'Evidence': {'EvidenceSource': 'PublishedEntraDocs', 'ObservedAtUtc': when, 'Result': 'Pending',
                         'PublicSourceRevision': source['revision'], 'PublicCaptureSha256': source['captureSha256']}}


def apply_policy(documents, result, evidence):
    if not result['complete']:
        raise ValueError('Public source comparison is incomplete')
    verified, excluded = (doc['Applications'] for doc in documents[:2])
    eligible = {}
    deferred = {}
    for app_id, sources in sorted(evidence.items()):
        if app_id in verified or app_id in excluded:
            deferred[app_id] = 'ExistingRecord'
        elif (row := candidate_row(app_id, sources)) is None:
            deferred[app_id] = 'OutsideAdmissionPolicy'
        else:
            eligible[app_id] = row
    if len(eligible) > MAX_ADDITIONS:
        return {}, deferred | dict.fromkeys(eligible, 'BatchLimitExceeded')
    return eligible, deferred
