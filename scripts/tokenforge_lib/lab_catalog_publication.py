"""Prepare exact AppId promotions and authorize a guarded publication attempt."""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re
import subprocess
import tempfile

from tokenforge_lib import (
    appid_review_inputs as reviewer, catalog_promotion as staging, catalog_publication as publisher,
    lab_appid_readback as readback_tool, lab_files, lab_publication_journal as journal_store,
    lab_publication_receipts as receipts,
)
from tokenforge_lib.catalog_quality import CATALOG_FILES, PublicCatalogReview
from tokenforge_lib.catalog_review import canonical_json
from tokenforge_lib.json_io import sha256_bytes
from tokenforge_lib.lab_state import JOURNAL_POLICY
from tokenforge_offline_catalog import decode


def assert_public_diff(receipt, apps, expected, additions=None):
    files = receipt['changes']
    if set(files) - set(CATALOG_FILES):
        raise ValueError('Unexpected automatic publication file')
    for index, name in enumerate(CATALOG_FILES):
        change = files.get(name, {'applications': {}, 'metadata': {}})
        if set(change['applications']) != (set(apps) if index != 1 else expected):
            raise ValueError('Automatic publication AppIDs differ from authorized candidates')
        allowed_metadata = {'UpdatedAt', 'Summary'} if index == 1 else {'UpdatedAt'}
        if index == 1 and additions is not None:
            if change['metadata'].get('PublicAdditions') != {
                    'before': None, 'after': additions, 'added': True, 'removed': False}:
                raise ValueError('Automatic publication changed legacy provenance')
            allowed_metadata.add('PublicAdditions')
        if set(change['metadata']) - allowed_metadata:
            raise ValueError('Unexpected automatic publication metadata')
        for application in change['applications'].values():
            if (index == 1 and (not application['removed'] or application['added'])
                    or index != 1 and (not application['added'] or application['removed'])):
                raise ValueError('Automatic publication may only promote new verified entries')


def upstream_review(nonverified, app_ids, candidate):
    """Record source gaps without granting a scheduler permission to create a third-party PR."""
    reviews = []
    for upstream in nonverified.get('Upstream', []):
        url = upstream['url']
        match = re.fullmatch(r'https://raw\.githubusercontent\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/[^?#]+', url)
        if not match:
            continue
        missing = []
        for app in app_ids:
            record = nonverified['Applications'].get(app, {}).get('CatalogRecord', {})
            attrs = record.get('Records', {}).get('Discovery///', {}).get('Attributes', {})
            if not any(claim.get('Location') == url for claim in attrs.get('SourceClaims', [])):
                missing.append(app)
        if missing:
            reviews.append({'repository': match[1], 'sourceRevision': upstream['revision'], 'appIds': missing,
                            'requiresApprovalToOpenPr': match[1].split('/', 1)[0].casefold() != 'nathanmcnulty'})
    return {'catalogCandidate': candidate, 'basis': 'published-source-snapshot',
            'requiresCurrentSourceAndFieldVerification': True, 'sources': reviews}


@dataclass(frozen=True)
class Promotion:
    commit: str
    review: dict
    review_sha256: str
    evidence: dict
    upstream_review: dict
    count: int


def exclude_catalog_conflicts(eligible, excluded, blocked):
    # Do not override contrary catalog evidence in automatic publication.
    for app in list(eligible.keys() & excluded.keys()):
        observation = excluded[app].get('Evidence') or {}
        if (excluded[app].get('Disposition') not in ('Pending', 'CouldntAdd')
                or observation.get('Result') in ('NonMicrosoftOwner', 'ManagedIdentity')
                or observation.get('SignInAudience') not in (
                    {None} | {record.get('audience') for record in eligible[app]})):
            eligible.pop(app)
            blocked[app] = 'CatalogConflict'


def prepare_promotion(repo, base, documents, eligible, timestamps, issuer):
    parent = base.commit
    verified, excluded, ledger = (doc['Applications'] for doc in documents)
    app_ids = sorted(eligible)
    records = [record for app in app_ids for record in eligible[app]]
    records = list({record['receiptId']: record for record in records}.values())
    unsigned = {'format': 'TokenForgeReviewedAppIdEvidence', 'schemaVersion': 1,
                'issue': readback_tool.ISSUE, 'issuer': issuer, 'records': records}
    reviewed = reviewer.read_reviewed(unsigned, readback_tool.ISSUE)
    source_pins = {row['receiptSha256'] for row in records}
    when = max([datetime.fromtimestamp(int(base._read('show', '-s', '--format=%ct', parent)), timezone.utc)]
               + [timestamps[digest] for digest in source_pins])
    counts = Counter(row['Disposition'] for row in excluded.values())
    was_excluded = set(app_ids) & excluded.keys()
    proposal_inputs = {'Upstream': documents[1].get('Upstream', []),
                       'Applications': {app: excluded[app] for app in was_excluded}}
    additions = staging.preserve_additions(documents[1], app_ids)
    changed = set()
    for app in app_ids:
        case = {'reviewState': 'MicrosoftOwner',
                'activeEvidenceIds': [wid for wid, row in reviewed.items() if row['appId'] == app]}
        updates, _ = staging.apply_case(app, case, reviewed, verified, excluded, ledger, when)
        if not updates:
            raise ValueError('Qualified candidate did not produce a promotion')
        changed.update(updates)
    candidate = staging.finish_candidate(base, documents, changed, counts, when, 'Publish verified Paseo catalog findings')
    diff = publisher.review(repo, parent, candidate)
    review = decode(diff)
    assert_public_diff(review, app_ids, was_excluded, additions)
    approval = sha256_bytes(diff)
    proposals = upstream_review(proposal_inputs, app_ids, candidate)
    return Promotion(candidate, review, approval, unsigned, proposals, len(app_ids))


def publish_candidate(args, journal, promotion, parent, sources, diagnostics):
    source_pins = {row['receiptSha256'] for row in promotion.evidence['records']}
    work = None

    def authorize(decision):
        nonlocal work
        work = Path(tempfile.mkdtemp(prefix='review-', dir=journal))
        key = lab_files.private_path(args.signing_key)
        signers = lab_files.private_path(args.allowed_signers)
        evidence_path = work / 'reviewed.json'
        lab_files.write_json(evidence_path, promotion.evidence)
        subprocess.run(['ssh-keygen', '-Y', 'sign', '-f', str(key), '-n',
                        'tokenforge-appid-review', str(evidence_path)], check=True, timeout=15,
                       stdin=subprocess.DEVNULL, capture_output=True)
        signed_bytes = evidence_path.read_bytes()
        if signed_bytes != canonical_json(promotion.evidence):
            raise ValueError('Publication evidence changed before signing')
        reviewer.verify_signature(signed_bytes, evidence_path.with_suffix('.json.sig').read_bytes(),
                                  promotion.evidence['issuer'], signers)
        if lab_files.write_json(work / 'catalog-review.json', promotion.review) != promotion.review_sha256:
            raise ValueError('Stored review differs from the exact catalog review')
        if promotion.upstream_review['sources']:
            lab_files.write_json(work / 'upstream-review.json', promotion.upstream_review)
        lab_files.sync_directory(journal)
        pin = journal_store.journal_entry(work / 'authorization.json', {
            'state': 'prepared', 'policy': JOURNAL_POLICY,
            'candidate': promotion.commit, 'expectedParent': parent, 'reviewSha256': promotion.review_sha256,
            'quality': decision, 'sourceRuns': {digest: sources[digest] for digest in sorted(source_pins)}})
        if args.publish:
            journal_store.journal_entry(work / 'attempted.json', {'state': 'attempted', 'authorizationSha256': pin})
        diagnostics['quality'] = decision

    if args.publish:
        try:
            outcome = publisher.publish(args.repo, parent, promotion.commit, promotion.review_sha256,
                                        before_push=authorize)
        except (OSError, ValueError, subprocess.SubprocessError):
            if work is not None and (work / 'attempted.json').exists():
                journal_store.save_result(work, {
                    'state': 'reconciliation-required', 'status': 'ReconciliationRequired',
                    'commit': promotion.commit, 'receipt': work.name,
                })
            raise
        if work is None:
            # Another writer already published this exact object. No local attempt.
            return outcome
        result = dict(outcome, state='confirmed')
    else:
        authorize(publisher.publication_quality(args.repo, promotion.review))
        result = {'state': 'prepared', 'status': 'Ready', 'commit': promotion.commit}
    result.update(**diagnostics, promotions=promotion.count, receipt=work.name,
                  upstreamSources=len(promotion.upstream_review['sources']))
    return journal_store.save_result(work, result)


def publish_ready(args):
    config = lab_files.load_config(args.config)
    state = lab_files.private_path(args.state, directory=True)
    journal = lab_files.private_path(args.journal, directory=True)
    with lab_files.worker_lock(state):
        parent = publisher.remote_tip(args.repo)
        publisher.fetch_tip(args.repo, parent)
        recovered = journal_store.reconcile(args.repo, journal, parent)
        if recovered:
            return recovered
        base = PublicCatalogReview(args.repo, parent)
        documents, _ = base.snapshot()
        verified, excluded = (doc['Applications'] for doc in documents[:2])
        snapshot = readback_tool.read_queue(config['issueNodeId'])
        queue, _, _ = reviewer.read_snapshot(snapshot, readback_tool.ISSUE)
        try:
            eligible, sources, timestamps, blocked = receipts.collect_evidence(
                state, config, base, queue.keys() - verified.keys(), datetime.now(timezone.utc))
        except receipts.CorruptReceipt as error:
            return {'status': 'Blocked', 'catalogCommit': parent, 'reasons': {error.reason: 1},
                    'runs': [{'run': error.run, 'reason': error.reason}]}
        exclude_catalog_conflicts(eligible, excluded, blocked)
        reasons = Counter(blocked.values())
        diagnostics = {'blocked': len(blocked), 'reasons': dict(reasons),
                       'contradicted': len(blocked) - reasons['IncompleteRun'] - reasons['UnboundPartial']}
        if not eligible:
            return {'status': 'Blocked' if blocked else 'NoWork', 'catalogCommit': parent, **diagnostics}
        promotion = prepare_promotion(args.repo, base, documents, eligible, timestamps, config['issuer'])
        return publish_candidate(args, journal, promotion, parent, sources, diagnostics)
