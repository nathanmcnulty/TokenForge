"""Draft, stage and verify private audience decisions against a pinned review."""

from copy import deepcopy
from datetime import datetime, time, timezone

from tokenforge_lib.audience_parent import AUDIENCE_FIELDS, candidate_parent, inputs
from tokenforge_lib.audience_receipts import REF, candidate_manifest, import_candidate
from tokenforge_catalog_candidate import candidate_commit, compact_json, git_write
from tokenforge_offline_catalog import (
    CATALOG_PATHS, OfflineCatalog, app_id_is_canonical, decode, read_blob,
)
from tokenforge_lib.review_cases import eligible_audience_claims
from tokenforge_lib.review_files import (
    MAX_FILE, MAX_RECEIPT, ReviewInputError, SHA256, digest, encoded, file_bytes, inventory,
    plain_date, private_write, validate_header,
)

EVIDENCE = 'applications.verified-evidence.json'


def selected_claims(acceptance, parent_pin, case_rows, *, allow_empty=False):
    validate_header(acceptance, 'TokenForgePrivateAudienceAcceptance',
                           {'reviewBundleSha256', 'acceptedOn', 'decisions'})
    day = plain_date(acceptance['acceptedOn'])
    decisions = acceptance['decisions']
    if (acceptance['reviewBundleSha256'] != parent_pin or not isinstance(decisions, list)
            or not (0 if allow_empty else 1) <= len(decisions) <= 100):
        raise ReviewInputError('An acceptance must pin the review bundle and select up to 100 exact cases')
    cases = {row['caseId']: row for row in case_rows}
    selected = {}
    for choice in decisions:
        if not isinstance(choice, dict) or choice.keys() != {
                'caseId', 'caseEvidenceSha256', 'claimSha256', 'reason'}:
            raise ReviewInputError('Invalid audience acceptance decision fields')
        case = cases.get(choice['caseId'])
        if (case is None or case['appId'] in selected or case['evidenceSha256'] != choice['caseEvidenceSha256']
                or not isinstance(choice['reason'], str) or not 1 <= len(choice['reason'].strip()) <= 512):
            raise ReviewInputError('An acceptance does not match a distinct active case')
        claim = eligible_audience_claims(case, day).get(choice['claimSha256'])
        if claim is None:
            raise ReviewInputError('An accepted claim must be the latest corroborated approved audience observation')
        selected[case['appId']] = (choice, claim)
    return day, selected


def candidate_documents(context, selected, acceptance_sha, day):
    blocked = [row for row in (context.rebase_rows or ()) if row['blockers']]
    if blocked:
        raise ReviewInputError(f'Cannot carry {len(blocked)} prior audience decisions, starting with {blocked[0]["appId"]}. '
                    'Run preflight for details.')
    documents = [decode(read_blob(context.parent, name)[0]) for name in CATALOG_PATHS]
    evidence = documents[2]['Applications']
    changes = []
    for app_id in sorted(selected.keys() | context.carried.keys()):
        row = evidence.get(app_id)
        if not isinstance(row, dict) or app_id not in documents[0]['Applications']:
            raise ReviewInputError('The exact app must already be in the verified catalog')
        prior = context.prior.get(app_id)
        carried = app_id in context.carried
        before = {'SignInAudience': row.get('SignInAudience')}
        if carried:
            before.update({key: row[key] for key in AUDIENCE_FIELDS[1:] if key in row})
            if day < plain_date(prior['reviewedValue']['acceptedOn']):
                raise ReviewInputError('A rebase cannot predate a previous decision')
            row.update(context.carried[app_id])
        elif prior:
            before['SignInAudienceReview'] = row['SignInAudienceReview']
        if app_id not in selected:
            changes.append({'appId': app_id, 'path': EVIDENCE, 'before': before,
                            'after': context.carried[app_id], 'decision': 'carried'})
            continue
        choice, claim = selected[app_id]
        if row.get('AudienceReviewedEvidenceIds') or (row.get('SignInAudienceReview') and prior is None):
            raise ReviewInputError('An existing catalog audience decision needs separate reconciliation')
        if prior and (plain_date(claim['source']['evidenceDate'])
                      <= plain_date(prior['reviewedValue']['source']['evidenceDate'])
                      or day < plain_date(prior['reviewedValue']['acceptedOn'])):
            raise ReviewInputError('A follow-up requires a newer observation and cannot predate the previous decision')
        if not prior and row.get('SignInAudience') == claim['value']:
            raise ReviewInputError('The selected value already matches the parent catalog')
        history = row.get('SignInAudienceReviewHistory', [])
        if prior:
            history = [*history, {'Value': row['SignInAudience'], 'Review': row['SignInAudienceReview']}]
        review = {
            'Classification': 'PrivateCandidate', 'ObservedOn': claim['source']['evidenceDate'],
            'SourceSha256': claim['source']['sha256'], 'ClaimSha256': choice['claimSha256'],
            'CaseEvidenceSha256': choice['caseEvidenceSha256'], 'AcceptanceSha256': acceptance_sha,
        }
        row.update(SignInAudience=claim['value'], SignInAudienceReview=review)
        after = {'SignInAudience': claim['value'], 'SignInAudienceReview': review}
        if history:
            row['SignInAudienceReviewHistory'] = history
            after['SignInAudienceReviewHistory'] = history
        change = {'appId': app_id, 'path': EVIDENCE, 'before': before, 'after': after}
        if prior:
            change['decision'] = 'confirmed' if history[-1]['Value'] == claim['value'] else 'superseded'
        changes.append(change)
    return documents, changes


def candidate_audit(current, revision, digest_by_name, documents, selected, accepted_on, prior_audience):
    audit = deepcopy(current)
    audit['catalog']['commit'] = revision
    audit['catalog']['sources'] = [{'path': row['path'], 'sha256': digest_by_name[row['path']]}
                                  for row in audit['catalog']['sources']]
    if prior_audience.keys() - {client['AppId'] for client in audit['clients']}:
        raise ReviewInputError('Prior decisions must stay within the reviewed cohort')
    for client in audit['clients']:
        app_id = client['AppId']
        prior = prior_audience.get(app_id, {})
        decision = dict(prior)
        if app_id in selected:
            _, picked = selected[app_id]
            if prior:
                decision['reviewHistory'] = [*prior.get('reviewHistory', []), prior['reviewedValue']]
            decision['reviewedValue'] = {
                **picked, 'acceptedOn': accepted_on.isoformat(), 'classification': 'privateCandidate',
            }
        if decision:
            client['catalogVerification'] = documents[2]['Applications'][app_id]
            client['after']['SignInAudience'].update(decision)
    return audit


def preflight(args):
    base, receipt, current, cases, as_of = inputs(args)
    with candidate_parent(args, base, receipt, current, None) as context:
        by_id = {case['caseId']: case for case in cases}
        eligible_from = as_of
        for row in context.rebase_rows:
            app = row['appId']
            prior = context.prior[app]['reviewedValue']
            eligible_from = max(eligible_from, plain_date(prior['acceptedOn']))
            observation_date = plain_date(prior['source']['evidenceDate'])
            row['previousObservationDate'] = observation_date.isoformat()
            case = by_id.get(f'{app}/SignInAudience')
            row['eligibleClaimSha256'] = (sorted(eligible_audience_claims(case, as_of, observation_date))
                                          if case and not row['blockers'] else [])
        return {'format': 'TokenForgeAudienceRebasePreflight', 'schemaVersion': 1,
                'reviewBundleSha256': args.review_bundle_sha256,
                'previousCandidateBundleSha256': args.previous_candidate_sha256,
                'newPublicCatalogCommit': base.commit, 'rollback': context.rollback,
                'earliestAcceptanceDate': eligible_from.isoformat(),
                'canCarryAll': len(context.carried) == len(context.rebase_rows),
                'carryableCount': len(context.carried),
                'blockedCount': len(context.rebase_rows) - len(context.carried), 'decisions': context.rebase_rows}


def acceptance_selection(acceptance, args, case_rows, as_of):
    day, selected = selected_claims(acceptance, args.review_bundle_sha256, case_rows, allow_empty=args.rebase)
    if day < as_of:
        raise ReviewInputError('An acceptance cannot predate the review round')
    return day, selected


def draft_acceptance(args):
    base, receipt, current, cases, as_of = inputs(args)
    case_pins = {case['caseId']: case['evidenceSha256'] for case in cases}
    if not (0 if args.rebase else 1) <= len(args.accept) <= 100:
        raise ReviewInputError('Select 1 to 100 exact cases, or request a carry-only rebase')
    decisions = []
    for identity, claim, reason in args.accept:
        app, _, field = identity.partition('/')
        if (field != 'SignInAudience' or not app_id_is_canonical(app) or not SHA256.fullmatch(claim)
                or identity not in case_pins):
            raise ReviewInputError('Each selection must identify an exact verified audience case and claim digest')
        decisions.append({'caseId': identity, 'caseEvidenceSha256': case_pins[identity],
                          'claimSha256': claim, 'reason': reason})
    acceptance = {'format': 'TokenForgePrivateAudienceAcceptance', 'schemaVersion': 1,
                  'reviewBundleSha256': args.review_bundle_sha256, 'acceptedOn': args.accepted_on,
                  'decisions': decisions}
    day, selected = acceptance_selection(acceptance, args, cases, as_of)
    raw = encoded(acceptance)
    if len(raw) > MAX_RECEIPT:
        raise ReviewInputError('Draft acceptance exceeds the acceptance file size limit')
    with candidate_parent(args, base, receipt, current, None) as context:
        documents, _ = candidate_documents(context, selected, digest(raw), day)
        # Exercise the same audit construction, including its cohort check, without creating a commit.
        hashes = {name: receipt['files'][f'snapshot/{name}'] for name in CATALOG_PATHS}
        candidate_audit(current, context.parent.commit, hashes, documents, selected, day, context.prior)
        entry = context.parent._read('ls-tree', context.parent.commit, '--', EVIDENCE)
        if entry.startswith(b'100644 ') and compact_json(documents[2]) + b'\n' == read_blob(context.parent, EVIDENCE)[0]:
            raise ReviewInputError('The candidate would leave the parent audience evidence unchanged')
    return raw


def stage(args, output):
    base, receipt, current, case_rows, as_of = inputs(args)
    raw = file_bytes(args.acceptance, MAX_RECEIPT, args.acceptance_sha256)
    day, selected = acceptance_selection(decode(raw), args, case_rows, as_of)
    with candidate_parent(args, base, receipt, current, output.parent) as context:
        documents, changes = candidate_documents(context, selected, args.acceptance_sha256, day)
        revision = candidate_commit(context.parent, documents, {2},
                                    datetime.combine(day, time.min, timezone.utc),
                                    'Stage private sign-in audience review')
        git_write(context.git, 'update-ref', REF, revision, data=None)
        git_write(context.git, 'bundle', 'create', str((output / 'candidate.bundle').resolve()),
                  REF, f'^{base.commit}', data=None)
        (output / 'candidate.bundle').chmod(0o600)
        candidate = OfflineCatalog(context.repository, revision, git_env=context.git.environment)
        snapshot = output / 'snapshot'
        snapshot.mkdir(mode=0o700)
        hashes = {}
        for name in CATALOG_PATHS:
            contents, source = read_blob(candidate, name)
            hashes[name] = source['sha256']
            private_write(snapshot / name, contents)
    audit = encoded(candidate_audit(current, revision, hashes, documents, selected, day, context.prior))
    payloads = {
        'acceptance.json': raw,
        'audit.json': audit,
        'candidate-diff.json': encoded(changes),
        'rollback.json': encoded(context.rollback),
        'trusted-v3.json': encoded({'SchemaVersion': 3, 'CatalogRevision': revision,
                                           'Files': hashes, 'PrivateAuditSha256': digest(audit)}),
    }
    for name, value in payloads.items():
        private_write(output / name, value)
    manifest = {'format': 'TokenForgePrivateAudienceCandidate', 'schemaVersion': 1,
                'parentCommit': context.parent.commit, 'candidateCommit': revision, 'files': inventory(output)}
    private_write(output / 'BUNDLE.json', encoded(manifest))
    pin = digest(encoded(manifest))
    return verify(args, output, pin)


def verify(args, root, pin):
    base, receipt, current, cases, as_of = inputs(args)
    outer = candidate_manifest(root, pin)
    actual = outer['files']

    def read(name):
        return file_bytes(root / name, MAX_FILE, actual[name])

    day, selected = acceptance_selection(decode(read('acceptance.json')), args, cases, as_of)
    revision = outer['candidateCommit']
    with candidate_parent(args, base, receipt, current, None) as context:
        if outer['parentCommit'] != context.parent.commit:
            raise ReviewInputError('The candidate parent differs from the pinned starting point')
        documents, changes = candidate_documents(context, selected, actual['acceptance.json'], day)
        if decode(read('candidate-diff.json')) != changes:
            raise ReviewInputError('The semantic diff differs from the accepted fields')
        candidate = import_candidate(root, outer, context.git, context.repository)
        if candidate._read('diff-tree', '--no-commit-id', '--name-only', '-r', context.parent.commit, revision).splitlines() != [
                EVIDENCE.encode()]:
            raise ReviewInputError('Candidate changes other catalog paths')
        for name, document in zip(CATALOG_PATHS, documents, strict=True):
            candidate_bytes = read_blob(candidate, name)[0]
            expected = (compact_json(document) + b'\n' if name == EVIDENCE
                        else read_blob(context.parent, name)[0])
            if candidate_bytes != read(f'snapshot/{name}') or candidate_bytes != expected:
                raise ReviewInputError('The Git candidate, snapshot or accepted fields disagree')
    hashes = {name: actual[f'snapshot/{name}'] for name in CATALOG_PATHS}
    if (decode(read('audit.json')) != candidate_audit(current, revision, hashes, documents, selected, day, context.prior)
            or decode(read('rollback.json')) != context.rollback):
        raise ReviewInputError('The private audit or rollback binding differs from the accepted candidate')
    return {'candidateBundleSha256': pin, 'parentCommit': context.parent.commit, 'candidateCommit': revision,
            'changedApps': len(changes), 'rollback': context.rollback}
