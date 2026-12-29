"""Prepare and verify immutable catalog review rounds and replay their audits."""

from dataclasses import dataclass

from tokenforge_lib import audit_comparison, metadata_claims, observed_audit
from tokenforge_offline_catalog import CATALOG_PATHS, OfflineCatalog, decode, read_blob
from tokenforge_lib.review_cases import CASE_STATES, apply_review_decisions, case_manifest, state_counts
from tokenforge_lib.review_files import (
    FILENAME, MAX_FILE, MAX_RECEIPT, ReviewInputError, copy_evidence, digest, encoded,
    file_bytes, file_digest, inventory, plain_date, private_write, validate_header,
)
from tokenforge_lib.review_plan import (
    copy_inputs, grant_capture_entries, resolve_plan_inputs, validate_plan,
)

RETAINED_CLAIMS = {'microsoftFirstPartyTable', 'publicDocumentation', 'publicDirectoryReadback',
                   'approvedDirectoryReadback'}


def build_current(catalog, paths, baseline, baseline_pin, *, include_grant_only_pairs=False, load_inventory=None):
    apps, table_source = {}, None
    config, config_sources = {}, []
    consent, consent_source = (), None
    consent_captures = ()
    if 'microsoftTable' in paths:
        path, checksum = paths['microsoftTable']
        apps = metadata_claims.microsoft_apps(path, checksum)
        table_source = {'kind': 'microsoftFirstPartyTable', 'url': metadata_claims.MICROSOFT_TABLE, 'sha256': checksum}
    if 'reviewedConfiguration' in paths:
        path, checksum = paths['reviewedConfiguration']
        config, source = metadata_claims.read_configuration(path, checksum, catalog.commit)
        config_sources.append(source)
    if 'approvedConfigurationReadback' in paths:
        path, checksum = paths['approvedConfigurationReadback']
        claims, source = metadata_claims.read_approved_configuration(path, checksum, catalog.commit)
        config_sources.append(source)
        for app, values in claims.items():
            config.setdefault(app, []).extend(values)
    if 'approvedGrantAudit' in paths:
        consent, consent_source = observed_audit.read_consent(*paths['approvedGrantAudit'])
    if 'approvedGrantAudits' in paths:
        consent_captures = [observed_audit.read_consent(path, checksum) for path, checksum in paths['approvedGrantAudits']]
    clients, _ = audit_comparison.audit_index(baseline)
    retained = {app: [(field, claim['value'], claim['source'])
                      for field, metadata in fields.items() for claim in metadata['claims']
                      if claim['source'].get('kind') in RETAINED_CLAIMS]
                for app, fields in clients.items()}
    if any(retained.values()):
        config_sources.append({'kind': 'retainedConfigurationBaseline', 'sha256': baseline_pin})
    if load_inventory is None:
        build_audit, source = observed_audit.build_audit, catalog
    else:
        build_audit, source = observed_audit.build_audit_from_inventory, load_inventory(catalog)
    return build_audit(source, apps, table_source, consent, consent_source, config, config_sources, retained,
                       consent_captures=consent_captures, include_grant_only_pairs=include_grant_only_pairs)


def stable_evidence(files):
    return {name: pin for name, pin in files.items() if name not in ('cases.json', 'review-decisions.json')}


class AuditVerifier:
    """Reuse the previous round's decoded audit, and its evidence during chain replay."""

    def __init__(self, *, reuse_evidence=False):
        self.previous = None
        self.reuse_evidence = reuse_evidence
        self.evidence_key = None
        self.expected_cases = None

    def read(self, path, pin):
        if self.previous is not None and self.previous[0] == pin:
            file_digest(path, MAX_FILE, pin)
            return self.previous[1:]
        raw = file_bytes(path, MAX_FILE, pin)
        audit = decode(raw)
        return audit, audit_comparison.audit_index(audit)


@dataclass(frozen=True)
class VerifiedRound:
    """Parsed inputs for immediate use by one round. Consumers treat the JSON as read-only."""

    receipt: dict
    audit: dict
    cases: list
    plan: dict
    baseline: dict | None
    comparison: dict | None


def verify_bundle(root, expected, *, audit_verifier=None):
    verified = verify_round(root, expected, audit_verifier=audit_verifier, plan_limit=MAX_FILE)
    return verified.receipt, verified.audit, verified.cases


def verify_round(root, expected, *, audit_verifier=None, plan_limit):
    if root.is_symlink() or not root.is_dir():
        raise ReviewInputError('Expected a local review bundle directory')
    raw = file_bytes(root / 'BUNDLE.json', MAX_RECEIPT, expected)
    receipt = decode(raw)
    validate_header(receipt, 'TokenForgeCatalogReviewBundle', {'catalogCommit', 'files', 'previousBundleSha256',
                                                               'decisionSha256', 'caseCounts'})
    files = inventory(root)
    if files != receipt['files']:
        raise ReviewInputError('Review bundle files differ from the pinned manifest')
    names = set(CATALOG_PATHS)
    fixed = {'audit.json', 'baseline.json', 'comparison.json', 'cases.json', 'plan.json', 'trusted-v3.json'}
    expected_paths = fixed | {f'snapshot/{key}' for key in names}
    allowable = expected_paths | {'review-decisions.json'}
    if not expected_paths <= files.keys() or any(
            name not in allowable and not (name.startswith('inputs/') and FILENAME.fullmatch(name[7:])) for name in files):
        raise ReviewInputError('Review bundle is missing required outputs')
    def read(key, limit=MAX_FILE):
        return decode(file_bytes(root / key, limit, files[key]))

    verifier = audit_verifier if audit_verifier is not None else AuditVerifier()
    current, current_index = verifier.read(root / 'audit.json', files['audit.json'])
    manifest = read('trusted-v3.json')
    if (len(current['catalog']['sources']) != len(names)
            or receipt['catalogCommit'] != current['catalog']['commit'] or manifest != {
        'SchemaVersion': 3, 'CatalogRevision': receipt['catalogCommit'], 'PrivateAuditSha256': files['audit.json'],
        'Files': {name: files[f'snapshot/{name}'] for name in names},
    } or manifest['Files'] != {row['path']: row['sha256'] for row in current['catalog']['sources']}):
        raise ReviewInputError('The catalog, snapshot and audit bindings disagree')
    cases = read('cases.json')
    if (not isinstance(cases, list) or any(row['state'] not in CASE_STATES for row in cases)
            or state_counts(cases) != receipt['caseCounts']):
        raise ReviewInputError('Review case counts disagree with the bundle')
    if len({row['caseId'] for row in cases}) != len(cases):
        raise ReviewInputError('Duplicate review case identity')
    plan = read('plan.json', plan_limit)
    include_grant_only = plan.get('includeGrantOnlyPairs', False)
    if type(include_grant_only) is not bool or current['schemaVersion'] != (2 if include_grant_only else 1):
        raise ReviewInputError('The review plan and private audit schema disagree')
    for capture in grant_capture_entries(plan):
        if files.get(f'inputs/{capture["file"]}') != capture['sha256']:
            raise ReviewInputError('A retained grant capture differs from the review plan')
    # Inventory has already hashed every file in this round. Reuse the
    # comparison and its active case evidence only for the pinned predecessor.
    evidence = stable_evidence(files) if verifier.reuse_evidence else None
    baseline = comparison = None
    if (receipt['decisionSha256'] is not None
            and verifier.evidence_key == (receipt['previousBundleSha256'], receipt['catalogCommit'], evidence)):
        expected_cases = verifier.expected_cases
    else:
        comparison = read('comparison.json')
        baseline, baseline_index = verifier.read(root / 'baseline.json', files['baseline.json'])
        expected_comparison = audit_comparison.summarize_indexed(
            baseline, current, baseline_index, current_index, files['baseline.json'], files['audit.json'],
            plain_date(plan['asOf']), plan['staleAfterDays'])
        if plan['catalogCommit'] != receipt['catalogCommit'] or expected_comparison != comparison:
            raise ReviewInputError('The review plan and evidence comparison disagree')
        expected_cases = case_manifest(comparison, current, [])
    active = [row for row in cases if row['state'] not in ('cleared', 'outsideCurrentCohort')]
    if [{**row, 'state': 'open', 'history': []} for row in active] != expected_cases:
        raise ReviewInputError('The active cases disagree with the current review queue')
    if receipt['decisionSha256'] != files.get('review-decisions.json'):
        raise ReviewInputError('The review decision pin does not match the saved decision file')
    verifier.previous = (files['audit.json'], current, current_index)
    if verifier.reuse_evidence:
        verifier.evidence_key = (expected, receipt['catalogCommit'], evidence)
        verifier.expected_cases = expected_cases
    return VerifiedRound(receipt, current, cases, plan, baseline, comparison)


def replay_bundle(args):
    verified = verify_round(args.bundle, args.bundle_sha256, plan_limit=MAX_RECEIPT)
    return replay_audit(args.catalog_repo, args.bundle, args.bundle_sha256, verified)


def replay_audit(repo, root, pin, verified, *, git_env=None, load_inventory=None):
    receipt = verified.receipt
    files = receipt['files']
    plan = verified.plan
    validate_plan(plan)
    inputs = {}

    def retained(name, expected):
        relative = f'inputs/{name}'
        if files.get(relative) != expected:
            raise ReviewInputError('A retained input does not match the review plan')
        inputs[relative] = expected
        return root / relative

    paths = resolve_plan_inputs(plan, retained)
    if inputs.keys() != {name for name in files if name.startswith('inputs/')}:
        raise ReviewInputError('The bundle contains inputs that are not referenced by the plan')
    baseline_pin = files['baseline.json']
    catalog = OfflineCatalog(repo, receipt['catalogCommit'], git_env=git_env)
    current = build_current(catalog, paths, verified.baseline, baseline_pin,
                            include_grant_only_pairs=plan.get('includeGrantOnlyPairs', False),
                            load_inventory=load_inventory)
    # The rebuilt audit can reference cached catalog rows. Keep it within this call.
    audit_pin = digest(encoded(current))
    if audit_pin != files['audit.json']:
        raise ReviewInputError('The audit does not reproduce from the pinned catalog and retained inputs')
    return {
        'format': 'TokenForgeCatalogAuditReplay', 'schemaVersion': 1, 'catalogCommit': catalog.commit,
        'bundleSha256': pin, 'baselineAuditSha256': baseline_pin, 'planSha256': files['plan.json'],
        'auditSha256': audit_pin, 'retainedInputCount': len(inputs),
    }


def seal(stage, revision, previous, decisions, cases):
    receipt = {'format': 'TokenForgeCatalogReviewBundle', 'schemaVersion': 1, 'catalogCommit': revision,
               'previousBundleSha256': previous, 'decisionSha256': decisions,
               'caseCounts': state_counts(cases), 'files': inventory(stage)}
    raw = encoded(receipt)
    private_write(stage / 'BUNDLE.json', raw)
    pin = digest(raw)
    verify_bundle(stage, pin)
    return {'bundleSha256': pin, 'catalogCommit': revision, 'caseCounts': receipt['caseCounts']}


def prepare(args, stage):
    plan, paths = copy_inputs(stage, args.plan, args.plan_sha256)
    catalog = OfflineCatalog(args.catalog_repo, plan['catalogCommit'])
    previous = None
    cases = []
    if args.previous:
        previous = args.previous_sha256
        prior_receipt, baseline, cases = verify_bundle(args.previous, previous)
        prior_plan = decode(file_bytes(args.previous / 'plan.json', MAX_RECEIPT, prior_receipt['files']['plan.json']))
        if plain_date(plan['asOf']) < plain_date(prior_plan['asOf']):
            raise ReviewInputError('A follow-up round cannot predate the previous round')
        baseline_raw = file_bytes(args.previous / 'audit.json', MAX_FILE, prior_receipt['files']['audit.json'])
    else:
        baseline_raw = file_bytes(args.baseline, MAX_FILE, args.baseline_sha256)
        baseline = decode(baseline_raw)
    baseline_pin = digest(baseline_raw)
    current = build_current(catalog, paths, baseline, baseline_pin,
                            include_grant_only_pairs=plan.get('includeGrantOnlyPairs', False))
    current_raw = encoded(current)
    comparison = audit_comparison.summarize(baseline, current, baseline_pin, digest(current_raw),
                                        plain_date(plan['asOf']), plan['staleAfterDays'])
    new_cases = case_manifest(comparison, current, cases)
    snapshot = stage / 'snapshot'
    snapshot.mkdir(mode=0o700)
    hashes = {}
    for name in CATALOG_PATHS:
        value, source = read_blob(catalog, name)
        hashes[name] = source['sha256']
        private_write(snapshot / name, value)
    trusted = {'SchemaVersion': 3, 'CatalogRevision': catalog.commit, 'Files': hashes,
               'PrivateAuditSha256': digest(current_raw)}
    for name, raw in {'baseline.json': baseline_raw, 'audit.json': current_raw,
                      'comparison.json': encoded(comparison), 'cases.json': encoded(new_cases),
                      'trusted-v3.json': encoded(trusted)}.items():
        private_write(stage / name, raw)
    return seal(stage, catalog.commit, previous, None, new_cases)


def review(args, stage):
    receipt, _, cases = verify_bundle(args.bundle, args.bundle_sha256)
    raw = file_bytes(args.decisions, MAX_RECEIPT, args.decisions_sha256)
    plan = decode(file_bytes(args.bundle / 'plan.json', MAX_RECEIPT, receipt['files']['plan.json']))
    cases = apply_review_decisions(cases, decode(raw), args.bundle_sha256, plain_date(plan['asOf']))
    for name, pin in receipt['files'].items():
        if name in ('cases.json', 'review-decisions.json'):
            continue
        target = stage / name
        target.parent.mkdir(mode=0o700, exist_ok=True)
        copy_evidence(args.bundle / name, target, MAX_FILE, pin)
    private_write(stage / 'cases.json', encoded(cases))
    private_write(stage / 'review-decisions.json', raw)
    return seal(stage, receipt['catalogCommit'], args.bundle_sha256, args.decisions_sha256, cases)


def draft_decisions(args):
    receipt, _, cases = verify_bundle(args.bundle, args.bundle_sha256)
    plan = decode(file_bytes(args.bundle / 'plan.json', MAX_RECEIPT, receipt['files']['plan.json']))
    pins = {case['caseId']: case['evidenceSha256'] for case in cases}
    decisions = {'format': 'TokenForgeCatalogReviewDecisions', 'schemaVersion': 1,
                 'bundleSha256': args.bundle_sha256, 'decidedOn': args.decided_on,
                 'decisions': [{'caseId': identity, 'evidenceSha256': pins.get(identity),
                                'state': state, 'reason': reason}
                               for identity, state, reason in args.decision]}
    apply_review_decisions(cases, decisions, args.bundle_sha256, plain_date(plan['asOf']))
    return decisions
