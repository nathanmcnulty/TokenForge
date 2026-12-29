"""Validate pinned AppId review inputs, evidence and capture membership."""

from datetime import date, datetime
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from tokenforge_lib import catalog_diff as delta
from tokenforge_lib.json_io import sha256_bytes as digest
from tokenforge_offline_catalog import (
    app_id_is_canonical, canonical, claim_ledger, claims_digest, decode, OfflineCatalog,
)
from tokenforge_public_membership import capture_ids

SOURCES = delta.SOURCE_NAMES
CANDIDATE = re.compile(
    r'- `([0-9a-f-]{36})` \| (sign-in and provisioning|sign-in|provisioning) \| '
    r'(audience unknown|multi-tenant|multi-tenant and personal|personal only) \| (publisher unknown|verified publisher)'
)

RECEIPT_SOURCES = {
    'MicrosoftOwner': {'SignInOwner', 'ServicePrincipalOwner', 'AuthoritativeMicrosoftRecord'},
    'NonMicrosoftOwner': {'SignInOwner', 'ServicePrincipalOwner', 'AuthoritativeOwnerRecord'},
    'ManagedIdentity': {'ServicePrincipalType'},
    'Inconclusive': {'CreationRefusal', 'OwnerUnavailable'},
    'Audience': {'DeclaredAudience'},
}


def json_text(data):
    return json.dumps(data, indent=2, sort_keys=True)


def read_bytes(path, expected=None):
    with path.open('rb') as stream:
        raw = stream.read(8_388_609)
    if len(raw) > 8_388_608:
        raise ValueError(f'{path.name} exceeds the JSON input size limit')
    checksum = digest(raw)
    if expected is not None and checksum != expected:
        raise ValueError(f'{path.name} fails its pinned SHA-256')
    return raw, checksum


def read_input(path, expected=None):
    raw, checksum = read_bytes(path, expected)
    return decode(raw), checksum


def read_snapshot(snapshot, issue_number):
    issue = snapshot['issue']
    number = issue.get('issue_number', issue.get('number'))
    url = issue.get('html_url', issue.get('url'))
    if number != issue_number or url != f'https://github.com/nathanmcnulty/TokenForge/issues/{issue_number}':
        raise ValueError('Snapshot issue does not match the job')
    updated = datetime.strptime(issue['updated_at'], '%Y-%m-%dT%H:%M:%SZ')
    body = issue['body']
    header, *lines = body.splitlines()
    if header != '<!-- tokenforge-signin-review:v3 -->':
        raise ValueError('Unexpected issue body marker')
    rows = {}
    for line in lines:
        match = CANDIDATE.fullmatch(line)
        if not match or not app_id_is_canonical(match[1]) or match[1] in rows:
            raise ValueError('Invalid or duplicate issue candidate')
        app_id, source, audience, publisher = match.groups()
        rows[app_id] = {'source': source, 'audienceHint': audience, 'publisherHint': publisher}
    return rows, updated, digest(body.encode())


def read_reviewed(document, issue):
    if (set(document) != {'format', 'schemaVersion', 'issue', 'issuer', 'records'}
            or document['format'] != 'TokenForgeReviewedAppIdEvidence'
            or document['schemaVersion'] != 1 or document['issue'] != issue
            or not re.fullmatch(r'[A-Za-z0-9_.@-]{1,100}', document['issuer'])):
        raise ValueError('Unsupported reviewed evidence document or mismatched issue')
    records = {}
    for entry in document['records']:
        fields = {'appId', 'observedOn', 'outcome', 'source', 'receiptSha256', 'receiptId', 'recordLocator'}
        optional = {'supersedes'} | ({'audience'} if entry['outcome'] == 'Audience' else set())
        if not fields <= entry.keys() or entry.keys() - fields - optional:
            raise ValueError('Unexpected reviewed evidence fields')
        if not app_id_is_canonical(entry['appId']):
            raise ValueError('Invalid reviewed evidence AppId')
        if not all(re.fullmatch(r'[A-Za-z0-9_.:/#-]{1,160}', entry[field])
                   for field in ('receiptId', 'recordLocator')):
            raise ValueError('Invalid reviewed receipt identity or record locator')
        if date.fromisoformat(entry['observedOn']).isoformat() != entry['observedOn']:
            raise ValueError('Invalid evidence date')
        if entry['source'] not in RECEIPT_SOURCES.get(entry['outcome'], set()):
            raise ValueError('Unsupported evidence source for disposition')
        if not re.fullmatch(r'[0-9a-f]{64}', entry['receiptSha256']):
            raise ValueError('Reviewed evidence requires an underlying receipt SHA-256')
        if 'supersedes' in entry and not re.fullmatch(r'[0-9a-f]{64}', entry['supersedes']):
            raise ValueError('Invalid correction reference')
        if entry['outcome'] == 'Audience' and entry.get('audience') not in {
                'AzureADMyOrg', 'AzureADMultipleOrgs', 'AzureADandPersonalMicrosoftAccount', 'PersonalMicrosoftAccount'}:
            raise ValueError('Expected a recognized authoritative audience')
        entry = dict(entry, issuer=document['issuer'])
        key = digest(json_text(entry).encode())
        if key in records:
            raise ValueError('Duplicate reviewed evidence')
        records[key] = entry
    return records


def merge_reviewed(previous, incoming):
    records = previous | incoming
    identities = {(entry['issuer'], entry['receiptId']) for entry in records.values()}
    if len(identities) != len(records):
        raise ValueError('An issuer reused a reviewed receipt ID for different evidence')
    for entry in incoming.values():
        target = entry.get('supersedes')
        if target is not None:
            prior = records.get(target)
            if (not prior or prior['appId'] != entry['appId'] or prior['issuer'] != entry['issuer']
                    or prior['observedOn'] >= entry['observedOn']
                    or (prior['outcome'] == 'Audience') != (entry['outcome'] == 'Audience')):
                raise ValueError('Correction must reference earlier evidence from the same issuer, AppId and dimension')
    return records


def verify_signature(document_bytes, signature_bytes, issuer, allowed_signers):
    if allowed_signers is None or not allowed_signers.is_file():
        raise ValueError('A local SSH allowed-signers file is required for reviewed evidence')
    with TemporaryDirectory() as directory:
        signature = Path(directory) / 'review.sig'
        signature.write_bytes(signature_bytes)
        result = subprocess.run(
            ['ssh-keygen', '-Y', 'verify', '-f', str(allowed_signers), '-I', issuer,
             '-n', 'tokenforge-appid-review', '-s', str(signature)],
            input=document_bytes, capture_output=True, timeout=10, check=False
        )
    if result.returncode != 0:
        raise ValueError('Reviewed evidence signature verification failed')


def read_catalog(repo, commit, captures):
    catalog = OfflineCatalog(repo, commit)
    verified = catalog.partition(True)['Applications']
    nonverified = catalog.partition(False)
    excluded = nonverified['Applications']
    claims = claim_ledger(verified, excluded)
    ledger = catalog.verified_evidence()
    if verified.keys() != ledger.keys():
        raise ValueError('Verified catalog and evidence keys disagree')
    membership = {}
    provenance = delta.pinned_sources(nonverified)
    delta.validate_additions(provenance['microsoftApps'], claims)
    for name, stamp in provenance.items():
        members = capture_ids(name, captures / (name + '.json'), stamp['sha256'])
        catalog_ids = {app_id for app_id, rows in claims.items()
                       if any(claim['Location'] == stamp['url'] for claim in rows)}
        additions = stamp['additions'].keys()
        if (len(members) != stamp['currentIdCount'] or members & additions
                or members | additions != catalog_ids):
            raise ValueError(f'{name} capture membership disagrees with the catalog source claims')
        membership[name] = members
    return (verified, excluded, ledger, membership), provenance, claims


def read_public_handoff(document, commit, proven_sources, pinned_claims):
    review = document['review']
    if (document['format'] != 'TokenForgePublicCatalogDelta' or document['schemaVersion'] != 1
            or document['baselineCommit'] != commit or document['complete'] is not True
            or document['sources'].keys() != SOURCES or review['coverageGaps'] != {}
            or any(row['status'] not in {'Compared', 'Unchanged', 'RevisionChangedSameContent'}
                   for row in document['sources'].values())
            or review['reviewItemCount'] != len(review['reviewItems'])
            or not isinstance(review['nextState']['cases'], dict)):
        raise ValueError('Expected a complete public review handoff for the pinned catalog')
    existing = {
        (row['appId'], source, row['previousClaimsSha256'], row['currentClaimsSha256'])
        for source, stamp in document['sources'].items() if stamp['status'] == 'Compared'
        for row in stamp['provenanceChanges']
    }
    additions = {}
    for row in document['newApplications']:
        if row['disposition'] != 'Pending':
            continue
        sources = row['sources']
        claim_digests = row.get('currentClaimsSha256', {})
        if 'currentClaimsSha256' in row and (
                not isinstance(claim_digests, dict) or claim_digests.keys() != set(sources)
                or any(not isinstance(value, str) or not re.fullmatch(r'[a-f0-9]{64}', value)
                       for value in claim_digests.values())):
            raise ValueError('Invalid new application currentClaimsSha256')
        for source in sources:
            addition = (row['appId'], source)
            if addition in additions:
                raise ValueError('Duplicate new application source in the replay inventory')
            additions[addition] = claim_digests.get(source)
    cases = {}
    for item in review['reviewItems']:
        app = item['appId']
        if not app_id_is_canonical(app) or app in cases or item['disposition'] != 'Pending':
            raise ValueError('Invalid public review AppId or disposition')
        evidence = {}
        for row in item['evidence']:
            source = row['source']
            pin = delta.claim_pin(proven_sources[source], app)
            values = [row[key] for key in ('url', 'previousClaims', 'currentClaims')]
            key = digest(canonical(values))
            if (source not in SOURCES or row['evidenceId'] != key or key in evidence
                    or not isinstance(row['previousClaims'], list) or not isinstance(row['currentClaims'], list)
                    or row['previousClaims'] == row['currentClaims']
                    or row['url'] != proven_sources[source]['url']
                    or row['previousCaptureSha256'] != pin['sha256']
                    or row['previousRevision'] != pin['revision']
                    or not re.fullmatch(r'[a-f0-9]{64}', row['captureSha256'])
                    or not re.fullmatch(r'[a-f0-9]{40}', row['revision'])
                    or key not in review['nextState']['cases'][app]['evidenceIds']
                    or document['sources'][source]['status'] != 'Compared'
                    or row['revision'] != document['sources'][source]['revision']
                    or row['captureSha256'] != document['sources'][source]['verifiedCaptureSha256']):
                raise ValueError('Invalid public review claim')
            before, after = (delta.claims_for(claims, row['url']) for claims in values[1:])
            if (len(before) != len(values[1]) or len(after) != len(values[2]) or before == after
                    or before != delta.claims_for(pinned_claims.get(app, ()), row['url'])
                    or (app in pinned_claims and
                        (app, source, claims_digest(before), claims_digest(after)) not in existing)
                    or (app not in pinned_claims and (app, source) not in additions)):
                raise ValueError('Public review claim disagrees with the exact AppId in the replay inventory')
            addition_digest = additions.get((app, source))
            if app not in pinned_claims and addition_digest is not None and addition_digest != claims_digest(after):
                raise ValueError('Public review claim disagrees with new application currentClaimsSha256')
            evidence[key] = {field: row[field] for field in (
                'source', 'revision', 'captureSha256', 'previousClaims', 'currentClaims'
            )}
        if not evidence:
            raise ValueError('Empty public review item')
        cases[app] = evidence
    return cases


def descriptor(job_path, job, name, reader=read_input):
    value = job[name]
    if set(value) != {'file', 'sha256'} or not re.fullmatch(r'[0-9a-f]{64}', value['sha256']):
        raise ValueError(f'{name} requires a file and pinned SHA-256')
    return reader(job_path.parent / value['file'], value['sha256'])


def read_job(path):
    job, job_hash = read_input(path)
    required = {'format', 'issue', 'snapshot', 'catalogCommit', 'captures'}
    if (not required <= job.keys() or job.keys() - required - {'reviewed', 'signature', 'publicHandoff'}
            or ('reviewed' in job) != ('signature' in job)
            or job['format'] != 'TokenForgeAppIdReviewJob'
            or type(job['issue']) is not int or job['issue'] <= 0
            or not re.fullmatch(r'[0-9a-f]{40}', job['catalogCommit'])):
        raise ValueError('Unsupported review job')
    return job, job_hash
