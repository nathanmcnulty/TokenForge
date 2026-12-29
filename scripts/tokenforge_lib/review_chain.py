"""Reproduce ordered review rounds and their requested histories."""

import os
from pathlib import Path

from tokenforge_lib import observed_audit
from tokenforge_offline_catalog import decode
from tokenforge_lib.review_cases import apply_review_decisions, case_manifest
from tokenforge_lib.review_files import (
    MAX_RECEIPT, ReviewInputError, digest, encoded, file_bytes, plain_date,
)
from tokenforge_lib.review_history import (
    CaseProgress, MetadataHistory, decision_review_metrics, exact_case_round,
    prepared_review_metrics,
)
from tokenforge_lib.review_rounds import AuditVerifier, replay_audit, stable_evidence, verify_round

CHAIN_REPORT_FORMATS = {
    'replay.json': 'TokenForgeCatalogReviewChainReplay',
    'case-progress.json': 'TokenForgeCatalogReviewChainCaseProgress',
    'review-metrics.json': 'TokenForgeCatalogReviewChainMetrics',
    'metadata-history.json': 'TokenForgeCatalogReviewChainMetadataHistory',
}
OPTIONAL_CHAIN_REPORT = 'metadata-history.json'


def replay_chain(catalog_repo, rounds, *, case_progress=False, case_history=None, metadata_app=None,
                 metadata_field=None, review_metrics=False, git_env=None):
    if case_history is not None:
        return replay_chain_reports(catalog_repo, rounds, (), case_history=case_history,
                                    git_env=git_env)['case-history']
    if case_progress:
        name = 'case-progress.json'
    elif metadata_app is not None:
        name = 'metadata-history.json'
    elif review_metrics:
        name = 'review-metrics.json'
    else:
        name = 'replay.json'
    return replay_chain_reports(catalog_repo, rounds, (name,), metadata_app=metadata_app,
                                metadata_field=metadata_field, git_env=git_env)[name]


def replay_chain_reports(catalog_repo, rounds, names, *, case_history=None, metadata_app=None, metadata_field=None,
                         git_env=None):
    catalog_repo = Path(catalog_repo).absolute()
    git_env = dict(os.environ if git_env is None else git_env)
    inventory_commit, catalog_inventory = None, None

    def load_inventory(catalog):
        nonlocal inventory_commit, catalog_inventory
        if catalog.commit != inventory_commit:
            catalog_inventory = None
            catalog_inventory = observed_audit.build_token_inventory_with_catalog(catalog)
            inventory_commit = catalog.commit
        return catalog_inventory

    verifier = AuditVerifier(reuse_evidence=True)
    progress = CaseProgress() if 'case-progress.json' in names else None
    history = MetadataHistory(metadata_app, metadata_field) if 'metadata-history.json' in names else None
    review_metrics = 'review-metrics.json' in names
    previous_pin, previous, previous_date, cases = None, None, None, []
    seed_audit_pin = None
    results = {name: [] for name in names}
    selectors = (case_history,) if isinstance(case_history, str) else case_history
    case_rounds = {case_id: [] for case_id in selectors or ()}
    for locator, pin in rounds:
        root = Path(locator)
        verified = verify_round(root, pin, audit_verifier=verifier, plan_limit=MAX_RECEIPT)
        receipt, audit = verified.receipt, verified.audit
        files = receipt['files']
        if receipt['previousBundleSha256'] != previous_pin:
            raise ReviewInputError('Each replay round must directly follow its supplied predecessor')
        if previous is None:
            seed_audit_pin = files['baseline.json']
        as_of = plain_date(verified.plan['asOf'])
        if previous_date is not None and as_of < previous_date:
            raise ReviewInputError('A follow-up round cannot predate the previous round')
        decision_pin = receipt['decisionSha256']
        decisions = None
        if decision_pin is not None:
            if previous is None or stable_evidence(files) != stable_evidence(previous['files']):
                raise ReviewInputError('A decision round must preserve the preceding round evidence files')
            decisions = decode(file_bytes(root / 'review-decisions.json', MAX_RECEIPT, decision_pin))
            if review_metrics:
                preceding_cases = cases
            cases = apply_review_decisions(cases, decisions, previous_pin, as_of)
        else:
            if previous is not None and files['baseline.json'] != previous['files']['audit.json']:
                raise ReviewInputError('A prepared round must use the preceding audit as its baseline')
            replay_audit(catalog_repo, root, pin, verified, git_env=git_env, load_inventory=load_inventory)
            cases = case_manifest(verified.comparison, audit, cases)
        case_pin = digest(encoded(cases))
        if case_pin != files['cases.json']:
            raise ReviewInputError('Review cases and history do not reproduce from the supplied chain')
        pins = {'bundleSha256': pin, 'catalogCommit': receipt['catalogCommit'],
                'auditSha256': files['audit.json'], 'casesSha256': case_pin, 'decisionSha256': decision_pin}
        base = dict(pins, caseCounts=receipt['caseCounts'])
        if 'replay.json' in results:
            results['replay.json'].append(base)
        dated = dict(base, asOf=as_of.isoformat(), planSha256=files['plan.json'])
        if case_rounds:
            case_pins = dict(pins, asOf=as_of.isoformat(), planSha256=files['plan.json'])
            decision_rows = decisions['decisions'] if decisions is not None else ()
            if len(case_rounds) == 1:
                case_id, rows = next(iter(case_rounds.items()))
                case = next((row for row in cases if row['caseId'] == case_id), None)
                targeted = any(row['caseId'] == case_id for row in decision_rows)
                rows.append(exact_case_round(case, rows[-1] if rows else None, decisions, targeted, case_pins))
            else:
                selected = {row['caseId']: row for row in cases if row['caseId'] in case_rounds}
                targeted_ids = {row['caseId'] for row in decision_rows if row['caseId'] in case_rounds}
                for case_id, rows in case_rounds.items():
                    rows.append(exact_case_round(selected.get(case_id), rows[-1] if rows else None,
                                                 decisions, case_id in targeted_ids, case_pins))
        if progress is not None:
            transitions = progress.prepared(cases, as_of) if decision_pin is None else progress.reviewed(decisions)
            results['case-progress.json'].append(dated | transitions)
        if history is not None:
            prepared = decision_pin is None
            transitions = history.prepared(catalog_repo, audit, pin, git_env) if prepared else None
            row = dict(dated | history.snapshot(cases), kind='prepared' if prepared else 'decision',
                       evidenceTransitions=transitions)
            if not prepared:
                row['decidedOn'] = decisions['decidedOn']
            results['metadata-history.json'].append(row)
        if review_metrics:
            metrics = (prepared_review_metrics(audit, verified.comparison, as_of) if decision_pin is None
                       else decision_review_metrics(preceding_cases, decisions))
            results['review-metrics.json'].append(dated | metrics)
            if decision_pin is not None:
                del preceding_cases
        del verified
        previous_pin, previous, previous_date = pin, receipt, as_of
    reports = {name: {'format': CHAIN_REPORT_FORMATS[name], 'schemaVersion': 1,
                      'seedAuditSha256': seed_audit_pin, 'rounds': rows}
               for name, rows in results.items()}
    if progress is not None:
        reports['case-progress.json']['unresolved'] = progress.unresolved(previous_date)
    if history is not None:
        reports['metadata-history.json'].update(appId=metadata_app, field=metadata_field)
    if selectors:
        histories = [{
            'format': 'TokenForgeCatalogReviewChainCaseHistory', 'schemaVersion': 1,
            'caseId': case_id, 'seedAuditSha256': seed_audit_pin, 'rounds': case_rounds[case_id],
        } for case_id in selectors]
        reports['case-history'] = histories[0] if len(histories) == 1 else histories
    return reports
