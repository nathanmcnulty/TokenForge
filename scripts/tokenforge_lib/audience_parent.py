"""Resolve the pinned catalog parent and check carrying prior audience decisions."""

import subprocess
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from tokenforge_lib.audience_receipts import import_candidate, previous_review
from tokenforge_lib.catalog_pack import isolated_catalog_git_environment
from tokenforge_offline_catalog import CATALOG_PATHS, OfflineCatalog, decode, read_blob
from tokenforge_lib.review_files import MAX_FILE, MAX_RECEIPT, ReviewInputError, file_bytes, plain_date
from tokenforge_lib.review_rounds import verify_bundle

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


def isolated_git(root, base):
    repository = root / 'objects.git'
    subprocess.run(['git', 'init', '--bare', '--quiet', '--object-format=sha1', '--template=', repository],
                   env=base.environment, capture_output=True, check=True, timeout=15)
    path = base._read('rev-parse', '--path-format=absolute', '--git-path', 'objects').strip()
    if not path.startswith(b'/') or b'\n' in path:
        raise ReviewInputError('Could not locate the pinned parent object database')
    (repository / 'objects/info/alternates').write_bytes(path + b'\n')
    return OfflineCatalog(repository, base.commit, git_env=base.environment), repository


def inputs(args):
    receipt, current, cases = verify_bundle(args.review_bundle, args.review_bundle_sha256)
    base = OfflineCatalog(args.catalog_repo, receipt['catalogCommit'],
                          git_env=isolated_catalog_git_environment())
    for name in CATALOG_PATHS:
        if read_blob(base, name)[1]['sha256'] != receipt['files'][f'snapshot/{name}']:
            raise ReviewInputError('The review snapshot differs from the pinned Git parent')
    plan = decode(file_bytes(args.review_bundle / 'plan.json', MAX_RECEIPT,
                                    receipt['files']['plan.json']))
    return base, receipt, current, cases, plain_date(plan['asOf'])


def rollback_spec(receipt, pin):
    return {'reviewBundleSha256': pin, 'catalogCommit': receipt['catalogCommit'],
            'auditSha256': receipt['files']['audit.json'], 'trustedManifestSha256': receipt['files']['trusted-v3.json']}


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
                raise ReviewInputError('A rebase requires a pinned previous private candidate')
            yield CandidateParent(git, repository, git, {}, rollback_spec(round_receipt, args.review_bundle_sha256), {})
            return
        prior_path = args.previous_candidate
        pin = args.previous_candidate_sha256
        previous, prior_audience = previous_review(prior_path, pin, round_receipt)
        files = previous['files']
        parent = import_candidate(prior_path, previous, git, repository)
        baseline = decode(file_bytes(args.review_bundle / 'baseline.json', MAX_FILE,
                                            round_receipt['files']['baseline.json']))
        old_commit = baseline['catalog']['commit']
        if parent._read('merge-base', old_commit, parent.commit).decode().strip() != old_commit:
            raise ReviewInputError('The previous candidate must descend from the pinned public catalog')
        if args.rebase != (old_commit != source.commit):
            raise ReviewInputError('Use --rebase when the public catalog pin advances')
        evidence = parent.verified_evidence()
        for app, metadata in prior_audience.items():
            row = evidence[app]
            if (row['SignInAudience'] != metadata['reviewedValue']['value']
                    or row['SignInAudienceReview']['ObservedOn'] != metadata['reviewedValue']['source']['evidenceDate']):
                raise ReviewInputError('Prior candidate decisions disagree with their audit')
        rollback = {'candidateBundleSha256': pin, 'catalogCommit': parent.commit,
                    'auditSha256': files['audit.json'], 'trustedManifestSha256': files['trusted-v3.json']}
        carried = {}
        assessments = None
        if args.rebase:
            if git._read('merge-base', old_commit, source.commit).decode().strip() != old_commit:
                raise ReviewInputError('The new public catalog must descend from the prior pin')
            cohort = {client['AppId'] for client in current['clients']}
            old_public = OfflineCatalog(repository, old_commit, git_env=git.environment)
            carried, assessments = assess_carry(old_public, git, evidence, prior_audience, cohort)
            parent = git
        yield CandidateParent(git, repository, parent, prior_audience, rollback, carried, assessments)
