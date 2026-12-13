#!/usr/bin/env python3
"""Stage and check an exact, private sign-in audience candidate."""

import argparse
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, time, timezone
from importlib import import_module
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from tokenforge_catalog_candidate import candidate_commit, compact_json, git_write
from tokenforge_offline_catalog import CATALOG_PATHS, OfflineCatalog, app_id_is_canonical, decode, read_blob

rounds = import_module('Run-TokenForgeCatalogReview')
ERROR = rounds.ReviewInputError
EVIDENCE = 'applications.verified-evidence.json'
REF = 'refs/heads/tokenforge-private-audience-candidate'
AUDIENCE_FIELDS = ('SignInAudience', 'SignInAudienceReview', 'SignInAudienceReviewHistory', 'AudienceReviewedEvidenceIds')


@dataclass
class CandidateParent:
    git: OfflineCatalog
    repository: Path
    parent: OfflineCatalog
    prior: dict
    rollback: dict
    carried: dict
    rebase_rows: list | None = None


def selected_claims(acceptance, parent_pin, case_rows, *, allow_empty=False):
    rounds.validate_header(acceptance, 'TokenForgePrivateAudienceAcceptance',
                           {'reviewBundleSha256', 'acceptedOn', 'decisions'})
    day = rounds.plain_date(acceptance['acceptedOn'])
    decisions = acceptance['decisions']
    if (acceptance['reviewBundleSha256'] != parent_pin or not isinstance(decisions, list)
            or not (0 if allow_empty else 1) <= len(decisions) <= 100):
        raise ERROR('An acceptance must pin the review bundle and select up to 100 exact cases')
    cases = {row['caseId']: row for row in case_rows}
    selected = {}
    for choice in decisions:
        if not isinstance(choice, dict) or choice.keys() != {
                'caseId', 'caseEvidenceSha256', 'claimSha256', 'reason'}:
            raise ERROR('Invalid audience acceptance decision fields')
        case = cases.get(choice['caseId'])
        if (case is None or case['appId'] in selected or case['evidenceSha256'] != choice['caseEvidenceSha256']
                or not isinstance(choice['reason'], str) or not 1 <= len(choice['reason'].strip()) <= 512):
            raise ERROR('An acceptance does not match a distinct active case')
        claim = rounds.eligible_audience_claims(case, day).get(choice['claimSha256'])
        if claim is None:
            raise ERROR('An accepted claim must be the latest corroborated approved audience observation')
        selected[case['appId']] = (choice, claim)
    return day, selected


def candidate_documents(context, selected, acceptance_sha, day):
    blocked = [row for row in (context.rebase_rows or ()) if row['blockers']]
    if blocked:
        raise ERROR(f'Cannot carry {len(blocked)} prior audience decisions, starting with {blocked[0]["appId"]}. '
                    'Run preflight for details.')
    documents = [decode(read_blob(context.parent, name)[0]) for name in CATALOG_PATHS]
    evidence = documents[2]['Applications']
    changes = []
    for app_id in sorted(selected.keys() | context.carried.keys()):
        row = evidence.get(app_id)
        if not isinstance(row, dict) or app_id not in documents[0]['Applications']:
            raise ERROR('The exact app must already be in the verified catalog')
        prior = context.prior.get(app_id)
        carried = app_id in context.carried
        before = {'SignInAudience': row.get('SignInAudience')}
        if carried:
            before.update({key: row[key] for key in AUDIENCE_FIELDS[1:] if key in row})
            if day < rounds.plain_date(prior['reviewedValue']['acceptedOn']):
                raise ERROR('A rebase cannot predate a previous decision')
            row.update(context.carried[app_id])
        elif prior:
            before['SignInAudienceReview'] = row['SignInAudienceReview']
        if app_id not in selected:
            changes.append({'appId': app_id, 'path': EVIDENCE, 'before': before,
                            'after': context.carried[app_id], 'decision': 'carried'})
            continue
        choice, claim = selected[app_id]
        if row.get('AudienceReviewedEvidenceIds') or (row.get('SignInAudienceReview') and prior is None):
            raise ERROR('An existing catalog audience decision needs separate reconciliation')
        if prior and (rounds.plain_date(claim['source']['evidenceDate'])
                      <= rounds.plain_date(prior['reviewedValue']['source']['evidenceDate'])
                      or day < rounds.plain_date(prior['reviewedValue']['acceptedOn'])):
            raise ERROR('A follow-up requires a newer observation and cannot predate the previous decision')
        if not prior and row.get('SignInAudience') == claim['value']:
            raise ERROR('The selected value already matches the parent catalog')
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


def isolated_git(root, base):
    repository = root / 'objects.git'
    subprocess.run(['git', 'init', '--bare', '--quiet', '--object-format=sha1', '--template=', repository],
                   env=base.environment, capture_output=True, check=True, timeout=15)
    path = base._read('rev-parse', '--path-format=absolute', '--git-path', 'objects').strip()
    if not path.startswith(b'/') or b'\n' in path:
        raise ERROR('Could not locate the pinned parent object database')
    (repository / 'objects/info/alternates').write_bytes(path + b'\n')
    return OfflineCatalog(repository, base.commit, git_env=base.environment), repository


def inputs(args):
    receipt, current, cases = rounds.verify_bundle(args.review_bundle, args.review_bundle_sha256)
    base = OfflineCatalog(args.catalog_repo, receipt['catalogCommit'],
                          git_env=rounds.isolated_catalog_git_environment())
    for name in CATALOG_PATHS:
        if read_blob(base, name)[1]['sha256'] != receipt['files'][f'snapshot/{name}']:
            raise ERROR('The review snapshot differs from the pinned Git parent')
    plan = decode(rounds.file_bytes(args.review_bundle / 'plan.json', rounds.MAX_RECEIPT,
                                    receipt['files']['plan.json']))
    return base, receipt, current, cases, rounds.plain_date(plan['asOf'])


def candidate_audit(current, revision, digest_by_name, documents, selected, accepted_on, prior_audience):
    audit = deepcopy(current)
    audit['catalog']['commit'] = revision
    audit['catalog']['sources'] = [{'path': row['path'], 'sha256': digest_by_name[row['path']]}
                                  for row in audit['catalog']['sources']]
    if prior_audience.keys() - {client['AppId'] for client in audit['clients']}:
        raise ERROR('Prior decisions must stay within the reviewed cohort')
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


def rollback_spec(receipt, pin):
    return {'reviewBundleSha256': pin, 'catalogCommit': receipt['catalogCommit'],
            'auditSha256': receipt['files']['audit.json'], 'trustedManifestSha256': receipt['files']['trusted-v3.json']}


def candidate_manifest(root, pin):
    if root.is_symlink():
        raise ERROR('The candidate directory must not be a symlink')
    outer = decode(rounds.file_bytes(root / 'BUNDLE.json', rounds.MAX_RECEIPT, pin))
    rounds.validate_header(outer, 'TokenForgePrivateAudienceCandidate', {'parentCommit', 'candidateCommit', 'files'})
    actual = rounds.inventory(root)
    required = {'candidate.bundle', 'acceptance.json', 'candidate-diff.json', 'audit.json', 'rollback.json',
                'trusted-v3.json', *(f'snapshot/{name}' for name in CATALOG_PATHS)}
    if actual != outer['files'] or set(actual) != required:
        raise ERROR('The candidate package files differ from the pin')
    return outer


def import_candidate(root, outer, git, repository):
    files = outer['files']
    revision = outer['candidateCommit']
    with TemporaryDirectory(dir=repository) as scratch:
        bundle = Path(scratch) / 'candidate.bundle'
        rounds.copy_evidence(root / 'candidate.bundle', bundle, rounds.MAX_FILE, files['candidate.bundle'])
        references = git._read('bundle', 'unbundle', str(bundle.resolve())).decode().splitlines()
    if references != [f'{revision} {REF}']:
        raise ERROR('The Git bundle must contain exactly the private candidate reference')
    candidate = OfflineCatalog(repository, revision, git_env=git.environment)
    if candidate._read('rev-list', '--parents', '-n', '1', revision).decode().strip() != f'{revision} {outer["parentCommit"]}':
        raise ERROR('The candidate does not have exactly the recorded parent')
    for name in CATALOG_PATHS:
        if read_blob(candidate, name)[1]['sha256'] != files[f'snapshot/{name}']:
            raise ERROR('The Git candidate differs from its snapshot')
    manifest = decode(rounds.file_bytes(root / 'trusted-v3.json', rounds.MAX_RECEIPT, files['trusted-v3.json']))
    if manifest != {'SchemaVersion': 3, 'CatalogRevision': revision, 'PrivateAuditSha256': files['audit.json'],
                   'Files': {name: files[f'snapshot/{name}'] for name in CATALOG_PATHS}}:
        raise ERROR('The candidate trusted manifest does not bind its snapshot and audit')
    return candidate


def previous_review(root, pin, round_receipt):
    previous = candidate_manifest(root, pin)
    files = previous['files']
    acceptance = decode(rounds.file_bytes(root / 'acceptance.json', rounds.MAX_RECEIPT, files['acceptance.json']))
    if acceptance['reviewBundleSha256'] != round_receipt['previousBundleSha256']:
        raise ERROR('The follow-up review must directly follow the previous candidate’s review round')
    audit = decode(rounds.file_bytes(root / 'audit.json', rounds.MAX_FILE, files['audit.json']))
    prior = {}
    for client in audit['clients']:
        metadata = client['after']['SignInAudience']
        if 'reviewedValue' in metadata:
            prior[client['AppId']] = {key: metadata[key] for key in ('reviewedValue', 'reviewHistory') if key in metadata}
    if not prior:
        raise ERROR('The previous candidate has no prior audience decisions')
    return previous, prior


def assess_carry(old_public, new_public, private_evidence, app_ids, cohort):
    old = old_public.verified_evidence()
    new = new_public.verified_evidence()
    retained = new_public.partition(True)['Applications']
    carried = {}
    rows = []
    for app in sorted(app_ids):
        blockers = []
        changed = []
        if app not in retained:
            blockers.append('verifiedMembershipChanged')
        elif app not in old or app not in new:
            blockers.append('missingVerifiedEvidence')
        else:
            changed = [key for key in AUDIENCE_FIELDS
                       if (key in old[app], old[app].get(key)) != (key in new[app], new[app].get(key))]
            if new[app].get('AudienceReviewedEvidenceIds'):
                blockers.append('signedPublicAudienceReview')
            if changed:
                blockers.append('publishedAudienceChanged')
        if app not in cohort:
            blockers.append('outsideReviewCohort')
        if not blockers:
            private = private_evidence[app]
            carried[app] = {key: private[key] for key in AUDIENCE_FIELDS[:-1] if key in private}
        rows.append({'appId': app, 'blockers': blockers, 'changedPublicFields': changed})
    return carried, rows


@contextmanager
def candidate_parent(args, source, round_receipt, current, scratch_parent):
    with TemporaryDirectory(dir=scratch_parent) as scratch:
        git, repository = isolated_git(Path(scratch), source)
        if not args.previous_candidate:
            if args.rebase:
                raise ERROR('A rebase requires a pinned previous private candidate')
            yield CandidateParent(git, repository, git, {}, rollback_spec(round_receipt, args.review_bundle_sha256), {})
            return
        prior_path = args.previous_candidate
        pin = args.previous_candidate_sha256
        previous, prior_audience = previous_review(prior_path, pin, round_receipt)
        files = previous['files']
        parent = import_candidate(prior_path, previous, git, repository)
        baseline = decode(rounds.file_bytes(args.review_bundle / 'baseline.json', rounds.MAX_FILE,
                                            round_receipt['files']['baseline.json']))
        old_commit = baseline['catalog']['commit']
        if parent._read('merge-base', old_commit, parent.commit).decode().strip() != old_commit:
            raise ERROR('The previous candidate must descend from the pinned public catalog')
        if args.rebase != (old_commit != source.commit):
            raise ERROR('Use --rebase when the public catalog pin advances')
        evidence = parent.verified_evidence()
        for app, metadata in prior_audience.items():
            row = evidence[app]
            if (row['SignInAudience'] != metadata['reviewedValue']['value']
                    or row['SignInAudienceReview']['ObservedOn'] != metadata['reviewedValue']['source']['evidenceDate']):
                raise ERROR('Prior candidate decisions disagree with their audit')
        rollback = {'candidateBundleSha256': pin, 'catalogCommit': parent.commit,
                    'auditSha256': files['audit.json'], 'trustedManifestSha256': files['trusted-v3.json']}
        carried = {}
        assessments = None
        if args.rebase:
            if git._read('merge-base', old_commit, source.commit).decode().strip() != old_commit:
                raise ERROR('The new public catalog must descend from the prior pin')
            cohort = {client['AppId'] for client in current['clients']}
            old_public = OfflineCatalog(repository, old_commit, git_env=git.environment)
            carried, assessments = assess_carry(old_public, git, evidence, prior_audience, cohort)
            parent = git
        yield CandidateParent(git, repository, parent, prior_audience, rollback, carried, assessments)


def preflight(args):
    base, receipt, current, cases, as_of = inputs(args)
    with candidate_parent(args, base, receipt, current, None) as context:
        by_id = {case['caseId']: case for case in cases}
        eligible_from = as_of
        for row in context.rebase_rows:
            app = row['appId']
            prior = context.prior[app]['reviewedValue']
            eligible_from = max(eligible_from, rounds.plain_date(prior['acceptedOn']))
            observation_date = rounds.plain_date(prior['source']['evidenceDate'])
            row['previousObservationDate'] = observation_date.isoformat()
            case = by_id.get(f'{app}/SignInAudience')
            row['eligibleClaimSha256'] = (sorted(rounds.eligible_audience_claims(case, as_of, observation_date))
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
        raise ERROR('An acceptance cannot predate the review round')
    return day, selected


def draft_acceptance(args):
    base, receipt, current, cases, as_of = inputs(args)
    case_pins = {case['caseId']: case['evidenceSha256'] for case in cases}
    if not (0 if args.rebase else 1) <= len(args.accept) <= 100:
        raise ERROR('Select 1 to 100 exact cases, or request a carry-only rebase')
    decisions = []
    for identity, claim, reason in args.accept:
        app, _, field = identity.partition('/')
        if (field != 'SignInAudience' or not app_id_is_canonical(app) or not rounds.SHA256.fullmatch(claim)
                or identity not in case_pins):
            raise ERROR('Each selection must identify an exact verified audience case and claim digest')
        decisions.append({'caseId': identity, 'caseEvidenceSha256': case_pins[identity],
                          'claimSha256': claim, 'reason': reason})
    acceptance = {'format': 'TokenForgePrivateAudienceAcceptance', 'schemaVersion': 1,
                  'reviewBundleSha256': args.review_bundle_sha256, 'acceptedOn': args.accepted_on,
                  'decisions': decisions}
    day, selected = acceptance_selection(acceptance, args, cases, as_of)
    raw = rounds.encoded(acceptance)
    if len(raw) > rounds.MAX_RECEIPT:
        raise ERROR('Draft acceptance exceeds the acceptance file size limit')
    with candidate_parent(args, base, receipt, current, None) as context:
        documents, _ = candidate_documents(context, selected, rounds.digest(raw), day)
        # Exercise the same audit construction, including its cohort check, without creating a commit.
        hashes = {name: receipt['files'][f'snapshot/{name}'] for name in CATALOG_PATHS}
        candidate_audit(current, context.parent.commit, hashes, documents, selected, day, context.prior)
        entry = context.parent._read('ls-tree', context.parent.commit, '--', EVIDENCE)
        if entry.startswith(b'100644 ') and compact_json(documents[2]) + b'\n' == read_blob(context.parent, EVIDENCE)[0]:
            raise ERROR('The candidate would leave the parent audience evidence unchanged')
    return raw


def stage(args, output):
    base, receipt, current, case_rows, as_of = inputs(args)
    raw = rounds.file_bytes(args.acceptance, rounds.MAX_RECEIPT, args.acceptance_sha256)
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
            rounds.private_write(snapshot / name, contents)
    audit = rounds.encoded(candidate_audit(current, revision, hashes, documents, selected, day, context.prior))
    payloads = {
        'acceptance.json': raw,
        'audit.json': audit,
        'candidate-diff.json': rounds.encoded(changes),
        'rollback.json': rounds.encoded(context.rollback),
        'trusted-v3.json': rounds.encoded({'SchemaVersion': 3, 'CatalogRevision': revision,
                                           'Files': hashes, 'PrivateAuditSha256': rounds.digest(audit)}),
    }
    for name, value in payloads.items():
        rounds.private_write(output / name, value)
    manifest = {'format': 'TokenForgePrivateAudienceCandidate', 'schemaVersion': 1,
                'parentCommit': context.parent.commit, 'candidateCommit': revision, 'files': rounds.inventory(output)}
    rounds.private_write(output / 'BUNDLE.json', rounds.encoded(manifest))
    pin = rounds.digest(rounds.encoded(manifest))
    return verify(args, output, pin)


def verify(args, root, pin):
    base, receipt, current, cases, as_of = inputs(args)
    outer = candidate_manifest(root, pin)
    actual = outer['files']

    def read(name):
        return rounds.file_bytes(root / name, rounds.MAX_FILE, actual[name])

    day, selected = acceptance_selection(decode(read('acceptance.json')), args, cases, as_of)
    revision = outer['candidateCommit']
    with candidate_parent(args, base, receipt, current, None) as context:
        if outer['parentCommit'] != context.parent.commit:
            raise ERROR('The candidate parent differs from the pinned starting point')
        documents, changes = candidate_documents(context, selected, actual['acceptance.json'], day)
        if decode(read('candidate-diff.json')) != changes:
            raise ERROR('The semantic diff differs from the accepted fields')
        candidate = import_candidate(root, outer, context.git, context.repository)
        if candidate._read('diff-tree', '--no-commit-id', '--name-only', '-r', context.parent.commit, revision).splitlines() != [
                EVIDENCE.encode()]:
            raise ERROR('Candidate changes other catalog paths')
        for name, document in zip(CATALOG_PATHS, documents, strict=True):
            candidate_bytes = read_blob(candidate, name)[0]
            expected = (compact_json(document) + b'\n' if name == EVIDENCE
                        else read_blob(context.parent, name)[0])
            if candidate_bytes != read(f'snapshot/{name}') or candidate_bytes != expected:
                raise ERROR('The Git candidate, snapshot or accepted fields disagree')
    hashes = {name: actual[f'snapshot/{name}'] for name in CATALOG_PATHS}
    if (decode(read('audit.json')) != candidate_audit(current, revision, hashes, documents, selected, day, context.prior)
            or decode(read('rollback.json')) != context.rollback):
        raise ERROR('The private audit or rollback binding differs from the accepted candidate')
    return {'candidateBundleSha256': pin, 'parentCommit': context.parent.commit, 'candidateCommit': revision,
            'changedApps': len(changes), 'rollback': context.rollback}


class DraftArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        super().error('Invalid draft-acceptance arguments. See draft-acceptance --help.')


def main():
    # argparse can include raw argv in an error. Keep draft reasons private even on a syntax error.
    parser_type = DraftArgumentParser if 'draft-acceptance' in sys.argv[1:] else argparse.ArgumentParser
    parser = parser_type(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for mode in ('stage', 'verify', 'preflight', 'draft-acceptance'):
        command = commands.add_parser(mode, allow_abbrev=mode != 'draft-acceptance')
        command.add_argument('--catalog-repo', type=Path, default=Path('.'))
        command.add_argument('--review-bundle', type=Path, required=True)
        command.add_argument('--review-bundle-sha256', required=True)
        command.add_argument('--previous-candidate', type=Path)
        command.add_argument('--previous-candidate-sha256')
        if mode == 'preflight':
            command.set_defaults(rebase=True)
        else:
            command.add_argument('--rebase', action='store_true', help='Carry private audience decisions onto a newer public catalog')
        if mode == 'stage':
            command.add_argument('--acceptance', type=Path, required=True)
            command.add_argument('--acceptance-sha256', required=True)
            command.add_argument('--output', type=Path, required=True)
        elif mode == 'verify':
            command.add_argument('--candidate', type=Path, required=True)
            command.add_argument('--candidate-sha256', required=True)
        elif mode == 'draft-acceptance':
            command.add_argument('--accepted-on', required=True, metavar='YYYY-MM-DD')
            command.add_argument('--accept', action='append', nargs=3, default=[],
                                 metavar=('CASE_ID', 'CLAIM_SHA256', 'REASON'))
    args = parser.parse_args()
    if bool(args.previous_candidate) != bool(args.previous_candidate_sha256):
        parser.error('Supply --previous-candidate and --previous-candidate-sha256 together')
    if args.command == 'preflight' and not args.previous_candidate:
        parser.error('Preflight requires the pinned previous candidate')
    try:
        if args.command == 'draft-acceptance':
            raw = draft_acceptance(args)
            # Close this buffer before reporting success so a failed write is handled here.
            with open(sys.stdout.fileno(), 'wb', closefd=False) as output:
                output.write(raw)
            return
        if args.command == 'stage':
            result = rounds.output_transaction(args.output, lambda output: stage(args, output))
        elif args.command == 'verify':
            result = verify(args, args.candidate, args.candidate_sha256)
        else:
            result = preflight(args)
        print(rounds.encoded(result).decode('utf-8'), end='')
    except ERROR as exc:
        parser.exit(1, f'error: {exc}\n')
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError):
        if args.command == 'draft-acceptance':
            parser.exit(1, 'error: draft inputs failed verification or stdout could not be written\n')
        parser.exit(1, 'error: candidate inputs failed verification or local Git staging\n')


if __name__ == '__main__':
    main()
