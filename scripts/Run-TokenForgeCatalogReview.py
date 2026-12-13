#!/usr/bin/env python3
"""Prepare, verify and review immutable, private TokenForge evidence rounds."""

import argparse
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from datetime import date
import errno
import hashlib
from importlib import import_module
import json
import os
from pathlib import Path
import re
from selectors import DefaultSelector, EVENT_READ
import stat
import subprocess
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic

from tokenforge_offline_catalog import (
    CATALOG_PATHS, SUPPLEMENTAL_SCOPE_PATH, WEEKLY_SCOPE_PATH, OfflineCatalog, app_id_is_canonical,
    canonical, decode, read_blob,
)
from tokenforge_catalog_metadata import app_metadata, discovery_attributes

audit_tool = import_module('Measure-TokenForgeObservedClientAudit')
compare_tool = import_module('Compare-TokenForgeObservedClientAudits')
promote_output = import_module('New-TokenForgeRuntimePackages').promote_output
SHA256 = re.compile(r'[a-f0-9]{64}')
FILENAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}')
INPUTS = {'microsoftTable', 'reviewedConfiguration', 'approvedConfigurationReadback', 'approvedGrantAudit',
          'approvedGrantAudits'}
MAX_RECEIPT = 4 * 1024 * 1024
MAX_FILE = 128 * 1024 * 1024
MAX_BUNDLE = 512 * 1024 * 1024
MAX_INTAKE = 64 * 1024 * 1024
MAX_INTAKE_FILES = 500
HASH_CHUNK_BYTES = 1024 * 1024
MAX_PACK_BYTES = 512 * 1024 * 1024
MAX_PACK_OBJECTS = 25_000
MAX_TREE_LIST_BYTES = 16 * 1024 * 1024
PACK_GIT_TIMEOUT = 120
CASE_STATES = {'open', 'acknowledged', 'needsFollowup', 'cleared', 'outsideCurrentCohort'}
CASE_REASONS = ('conflict', 'staleObservation', 'unknown', 'observationDateUnknown')
MAX_CASE_LOOKUPS = 25
MAX_DRAFT_DECISIONS = 25


class ReviewInputError(ValueError):
    pass
RETAINED_CLAIMS = {'microsoftFirstPartyTable', 'publicDocumentation', 'publicDirectoryReadback',
                   'approvedDirectoryReadback'}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('utf-8')


def plain_date(value):
    if not isinstance(value, str) or date.fromisoformat(value).isoformat() != value:
        raise ReviewInputError('Expected a date in YYYY-MM-DD form')
    return date.fromisoformat(value)


@contextmanager
def open_evidence(path, limit, *, dir_fd=None):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags, dir_fd=dir_fd), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or (limit is not None and info.st_size > limit):
            raise ReviewInputError('Evidence input must be a bounded regular file')
        yield stream


def require_digest(actual, expected):
    if not isinstance(expected, str) or not SHA256.fullmatch(expected) or actual != expected:
        raise ReviewInputError('Evidence digest does not match its independent pin')


def file_bytes(path, limit, expected=None):
    with open_evidence(path, limit) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ReviewInputError('Evidence input exceeds its size limit')
    if expected is not None:
        require_digest(digest(raw), expected)
    return raw


def file_digest(path, limit, expected=None, *, destination=None):
    checksum = hashlib.sha256()
    size = 0
    with open_evidence(path, limit) as stream:
        while chunk := stream.read(min(HASH_CHUNK_BYTES, limit - size + 1)):
            size += len(chunk)
            if size > limit:
                raise ReviewInputError('Evidence input exceeds its size limit')
            checksum.update(chunk)
            if destination is not None:
                destination.write(chunk)
    actual = checksum.hexdigest()
    if expected is not None:
        require_digest(actual, expected)
    return actual, size


def open_private_output(path):
    return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb')


def private_write(path, raw):
    with open_private_output(path) as stream:
        stream.write(raw)


def copy_evidence(source, target, limit, expected):
    # The output transaction discards staged files if copying or verification fails.
    with open_private_output(target) as stream:
        _, size = file_digest(source, limit, expected, destination=stream)
    return size


def output_transaction(output, action):
    if output.exists() or output.is_symlink():
        raise ReviewInputError('Review output already exists. Choose a new round directory.')
    with TemporaryDirectory(prefix='.tokenforge-review-', dir=output.parent) as scratch:
        stage = Path(scratch) / 'round'
        stage.mkdir(mode=0o700)
        summary = action(stage)
        promote_output(stage, output)
    return summary


def validate_header(value, kind, keys):
    if (not isinstance(value, dict) or value.keys() != {'format', 'schemaVersion', *keys}
            or value['format'] != kind or type(value['schemaVersion']) is not int or value['schemaVersion'] != 1):
        raise ReviewInputError(f'Invalid {kind} document')


def grant_capture_entries(plan):
    inputs = plan['inputs']
    if 'approvedGrantAudits' not in inputs:
        return [inputs['approvedGrantAudit']] if 'approvedGrantAudit' in inputs else []
    plural = inputs['approvedGrantAudits']
    if ('approvedGrantAudit' in inputs or not isinstance(plural, dict)
            or plural.keys() != {'sameTenant', 'captures'} or plural['sameTenant'] is not True):
        raise ReviewInputError('Multiple grant audits require explicit same-tenant attestation and cannot use both input forms')
    captures = plural['captures']
    if not isinstance(captures, list) or not 1 <= len(captures) <= 24:
        raise ReviewInputError('Supply from 1 to 24 approved grant audit captures')
    for capture in captures:
        if (not isinstance(capture, dict) or capture.keys() != {'file', 'sha256'}
                or not isinstance(capture['file'], str) or not FILENAME.fullmatch(capture['file'])
                or not isinstance(capture['sha256'], str) or not SHA256.fullmatch(capture['sha256'])):
            raise ReviewInputError('Each approved grant capture requires a local filename and a SHA-256')
    if (len({item['file'] for item in captures}) != len(captures)
            or len({item['sha256'] for item in captures}) != len(captures)):
        raise ReviewInputError('Grant audit capture names and digests must be distinct')
    return sorted(captures, key=lambda item: item['sha256'])


def validate_plan(plan):
    keys = {'catalogCommit', 'asOf', 'staleAfterDays', 'inputs'}
    if isinstance(plan, dict) and 'includeGrantOnlyPairs' in plan:
        keys.add('includeGrantOnlyPairs')
        if type(plan['includeGrantOnlyPairs']) is not bool:
            raise ReviewInputError('includeGrantOnlyPairs must be a boolean')
    validate_header(plan, 'TokenForgeCatalogReviewPlan', keys)
    plain_date(plan['asOf'])
    if type(plan['staleAfterDays']) is not int or not 1 <= plan['staleAfterDays'] <= 3650:
        raise ReviewInputError('The stale threshold must be from 1 to 3650 days')
    if not isinstance(plan['inputs'], dict) or plan['inputs'].keys() - INPUTS:
        raise ReviewInputError('Unrecognized review plan inputs')


def resolve_plan_inputs(plan, resolve):
    def reference(item):
        if not isinstance(item, dict) or not {'file', 'sha256'} <= item.keys():
            raise ReviewInputError('Review inputs require file and sha256')
        name, expected = item['file'], item['sha256']
        if not isinstance(name, str) or not FILENAME.fullmatch(name):
            raise ReviewInputError('Review inputs must be named local files beside the plan')
        if not isinstance(expected, str) or not SHA256.fullmatch(expected):
            raise ReviewInputError('Review inputs require a SHA-256 digest')
        return resolve(name, expected), expected

    paths = {}
    for name, item in sorted(plan['inputs'].items()):
        if name == 'approvedGrantAudits':
            paths[name] = [reference(capture) for capture in grant_capture_entries(plan)]
            continue
        if not isinstance(item, dict) or item.keys() != {'file', 'sha256'}:
            raise ReviewInputError('Invalid review input pin')
        paths[name] = reference(item)
        if name == 'reviewedConfiguration':
            path, pin = paths[name]
            sources = decode(file_bytes(path, audit_tool.MAX_CONFIGURATION_BYTES, pin))['sources']
            if not isinstance(sources, list):
                raise ReviewInputError('Expected a reviewed configuration source list')
            for source in sources:
                reference(source)
    return paths


def intake_plan_inputs(plan, directory, *, destination=None):
    checked = {}
    remaining = MAX_INTAKE

    def retain(name, expected):
        nonlocal remaining
        source = directory / name
        path = source if destination is None else destination / name
        if name in checked:
            if checked[name] != expected:
                raise ReviewInputError('The same input filename has conflicting pins')
            return path
        if len(checked) >= MAX_INTAKE_FILES:
            raise ReviewInputError('Review intake exceeds its file or byte limit')
        limit = min(audit_tool.MAX_CONFIGURATION_BYTES, remaining)
        if destination is None:
            _, size = file_digest(source, limit, expected)
        else:
            size = copy_evidence(source, path, limit, expected)
        remaining -= size
        checked[name] = expected
        return path

    return resolve_plan_inputs(plan, retain)


def copy_inputs(stage, plan_path, plan_sha):
    raw = file_bytes(plan_path, MAX_RECEIPT, plan_sha)
    plan = decode(raw)
    validate_plan(plan)
    inputs = stage / 'inputs'
    inputs.mkdir(mode=0o700)
    private_write(stage / 'plan.json', raw)
    return plan, intake_plan_inputs(plan, plan_path.parent, destination=inputs)


def draft_plan(args):
    inputs = {}
    for name, options in (('microsoftTable', args.microsoft_table),
                          ('reviewedConfiguration', args.reviewed_configuration),
                          ('approvedConfigurationReadback', args.approved_configuration_readback)):
        if options:
            if len(options) != 1:
                raise ReviewInputError(f'Supply only one {name} pin')
            (filename, pin), = options
            inputs[name] = {'file': filename, 'sha256': pin}
    grants = [{'file': filename, 'sha256': pin} for filename, pin in args.approved_grant_audit]
    if args.same_tenant != (len(grants) > 1):
        raise ReviewInputError('Supply --same-tenant with multiple --approved-grant-audit pins only')
    if len(grants) > 1:
        inputs['approvedGrantAudits'] = {'sameTenant': True, 'captures': sorted(grants, key=lambda item: item['sha256'])}
    elif grants:
        inputs['approvedGrantAudit'] = grants[0]
    plan = {'format': 'TokenForgeCatalogReviewPlan', 'schemaVersion': 1, 'catalogCommit': args.catalog_commit,
            'asOf': args.as_of, 'staleAfterDays': args.stale_after_days, 'inputs': inputs}
    if args.include_grant_only_pairs:
        plan['includeGrantOnlyPairs'] = True
    validate_plan(plan)
    OfflineCatalog(args.catalog_repo, args.catalog_commit)
    if not args.input_dir.is_dir():
        raise ReviewInputError('Input directory must exist locally')
    intake_plan_inputs(plan, args.input_dir)
    return plan


def build_current(catalog, paths, baseline, baseline_pin, *, include_grant_only_pairs=False, load_inventory=None):
    apps, table_source = {}, None
    config, config_sources = {}, []
    consent, consent_source = (), None
    consent_captures = ()
    if 'microsoftTable' in paths:
        path, checksum = paths['microsoftTable']
        apps = audit_tool.microsoft_apps(path, checksum)
        table_source = {'kind': 'microsoftFirstPartyTable', 'url': audit_tool.MICROSOFT_TABLE, 'sha256': checksum}
    if 'reviewedConfiguration' in paths:
        path, checksum = paths['reviewedConfiguration']
        config, source = audit_tool.read_configuration(path, checksum, catalog.commit)
        config_sources.append(source)
    if 'approvedConfigurationReadback' in paths:
        path, checksum = paths['approvedConfigurationReadback']
        claims, source = audit_tool.read_approved_configuration(path, checksum, catalog.commit)
        config_sources.append(source)
        for app, values in claims.items():
            config.setdefault(app, []).extend(values)
    if 'approvedGrantAudit' in paths:
        consent, consent_source = audit_tool.read_consent(*paths['approvedGrantAudit'])
    if 'approvedGrantAudits' in paths:
        consent_captures = [audit_tool.read_consent(path, checksum) for path, checksum in paths['approvedGrantAudits']]
    clients, _ = compare_tool.audit_index(baseline)
    retained = {app: [(field, claim['value'], claim['source'])
                      for field, metadata in fields.items() for claim in metadata['claims']
                      if claim['source'].get('kind') in RETAINED_CLAIMS]
                for app, fields in clients.items()}
    if any(retained.values()):
        config_sources.append({'kind': 'retainedConfigurationBaseline', 'sha256': baseline_pin})
    if load_inventory is None:
        build_audit, source = audit_tool.build_audit, catalog
    else:
        build_audit, source = audit_tool._build_audit_from_inventory, load_inventory(catalog)
    return build_audit(source, apps, table_source, consent, consent_source, config, config_sources, retained,
                       consent_captures=consent_captures, include_grant_only_pairs=include_grant_only_pairs)


def case_manifest(comparison, current, historical):
    metadata = {row['AppId']: row['after'] for row in current['clients']}
    old = {row['caseId']: row for row in historical}
    rows = []
    for item in comparison['reviewQueue']['items']:
        app, field = item['appId'], item['field']
        identity = f'{app}/{field}'
        claims = metadata[app][field]
        binding = digest(canonical({'caseId': identity, 'reason': item['reason'], 'metadata': claims}))
        previous = old.pop(identity, None)
        same = (previous is not None and previous['evidenceSha256'] == binding
                and previous['state'] not in ('cleared', 'outsideCurrentCohort'))
        rows.append({'caseId': identity, 'evidenceSha256': binding, **item, 'metadata': claims,
                     'state': previous['state'] if same else 'open',
                     'history': previous['history'] if previous else []})
    for previous in old.values():
        state = 'cleared' if previous['appId'] in metadata else 'outsideCurrentCohort'
        rows.append({**previous, 'state': state})
    return rows


def inventory(root):
    if root.is_symlink() or not root.is_dir():
        raise ReviewInputError('Expected a local review bundle directory')
    result = {}
    total = 0
    pending = [root]
    while pending:
        directory = pending.pop()
        for path in sorted(directory.iterdir()):
            relative = path.relative_to(root).as_posix()
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode) and relative in ('snapshot', 'inputs'):
                pending.append(path)
                continue
            if not stat.S_ISREG(info.st_mode) or len(result) >= 512:
                raise ReviewInputError('Review bundle contains an invalid object or too many files')
            if relative == 'BUNDLE.json':
                continue
            if total + info.st_size > MAX_BUNDLE:
                raise ReviewInputError('Review bundle exceeds its aggregate byte limit')
            checksum, size = file_digest(path, min(MAX_FILE, MAX_BUNDLE - total))
            result[relative] = checksum
            total += size
    return result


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
        return audit, compare_tool.audit_index(audit)


@dataclass(frozen=True)
class _VerifiedRound:
    """Parsed inputs for immediate use by one round. Consumers treat the JSON as read-only."""

    receipt: dict
    audit: dict
    cases: list
    plan: dict
    baseline: dict | None
    comparison: dict | None


def verify_bundle(root, expected, *, audit_verifier=None):
    verified = _verify_bundle(root, expected, audit_verifier=audit_verifier, plan_limit=MAX_FILE)
    return verified.receipt, verified.audit, verified.cases


def _verify_bundle(root, expected, *, audit_verifier=None, plan_limit):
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
        expected_comparison = compare_tool.summarize_indexed(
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
    return _VerifiedRound(receipt, current, cases, plan, baseline, comparison)


def replay_bundle(args):
    verified = _verify_bundle(args.bundle, args.bundle_sha256, plan_limit=MAX_RECEIPT)
    return _replay_audit(args.catalog_repo, args.bundle, args.bundle_sha256, verified.receipt, verified=verified)


def replay_audit(repo, root, pin, receipt, *, git_env=None):
    return _replay_audit(repo, root, pin, receipt, git_env=git_env)


def _replay_audit(repo, root, pin, receipt, *, git_env=None, load_inventory=None, verified=None):
    files = receipt['files']
    plan = (decode(file_bytes(root / 'plan.json', MAX_RECEIPT, files['plan.json']))
            if verified is None else verified.plan)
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
    baseline = (decode(file_bytes(root / 'baseline.json', MAX_FILE, baseline_pin))
                if verified is None else verified.baseline)
    catalog = OfflineCatalog(repo, receipt['catalogCommit'], git_env=git_env)
    current = build_current(catalog, paths, baseline, baseline_pin,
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


def read_chain_manifest(path, pin):
    try:
        directory = path.parent.resolve(strict=True)
        raw = file_bytes(directory / path.name, MAX_RECEIPT, pin)
    except ReviewInputError as exc:
        raise ReviewInputError(f'Chain manifest: {exc}') from exc
    except OSError as exc:
        raise ReviewInputError('Chain manifest must be a readable regular file') from exc
    try:
        manifest = decode(raw.decode('utf-8'))
    except (ValueError, RecursionError) as exc:
        raise ReviewInputError('Chain manifest must be strict UTF-8 JSON') from exc
    validate_header(manifest, 'TokenForgeCatalogReviewChainManifest', {'rounds'})
    if not isinstance(manifest['rounds'], list) or not manifest['rounds']:
        raise ReviewInputError('Chain manifest requires a nonempty ordered rounds array')

    rounds = []
    for index, entry in enumerate(manifest['rounds'], start=1):
        if (not isinstance(entry, dict) or entry.keys() != {'path', 'sha256'}
                or not isinstance(entry['path'], str)
                or not isinstance(entry['sha256'], str) or not SHA256.fullmatch(entry['sha256'])):
            raise ReviewInputError(f'Chain manifest round {index} requires a path and an exact SHA-256 pin')
        locator = entry['path']
        parts = locator.split('/')
        if (any(part in ('', '.', '..') for part in parts)
                or re.search(r'[\\:\x00-\x1f\ud800-\udfff]', locator)):
            raise ReviewInputError(f'Chain manifest round {index} requires a relative directory path')
        root = directory
        for part in parts:
            root /= part
            try:
                mode = root.lstat().st_mode
            except OSError as exc:
                raise ReviewInputError(f'Chain manifest round {index} directory could not be read') from exc
            if not stat.S_ISDIR(mode):
                raise ReviewInputError(f'Chain manifest round {index} path must use real directories without symlinks')
        rounds.append((root, entry['sha256']))
    return rounds


class CaseProgress:
    """Track the current evidence streak from reproduced cases only."""

    limit = 25

    def __init__(self):
        self.cases = {}
        self.streaks = {}

    def prepared(self, cases, as_of):
        counts = dict.fromkeys(('new', 'unchanged', 'changed', 'reentered', 'reopened',
                                'resolved', 'leftCohort', 'returnedClear'), 0)
        streaks = {}
        for row in cases:
            identity = row['caseId']
            state, binding = row['state'], row['evidenceSha256']
            prior_state, prior_binding = self.cases.get(identity, (None, None))
            if state == 'outsideCurrentCohort':
                counts['leftCohort'] += prior_state != state
            elif state == 'cleared':
                counts['resolved'] += identity in self.streaks
                counts['returnedClear'] += prior_state == 'outsideCurrentCohort'
            else:
                first, observations = as_of, 1
                if prior_state is None:
                    counts['new'] += 1
                elif identity not in self.streaks:
                    counts['reentered'] += 1
                    counts['reopened'] += 1
                elif prior_binding != binding:
                    counts['changed'] += 1
                    counts['reopened'] += prior_state != 'open'
                else:
                    counts['unchanged'] += 1
                    first, observations = self.streaks[identity]
                    observations += 1
                streaks[identity] = first, observations
            self.cases[identity] = state, binding
        self.streaks = streaks
        return {'kind': 'prepared', 'evidenceTransitions': counts}

    def reviewed(self, decisions):
        movements = {}
        reaffirmed = 0
        for row in decisions['decisions']:
            identity = row['caseId']
            prior_state, binding = self.cases[identity]
            state = row['state']
            if prior_state == state:
                reaffirmed += 1
            else:
                destinations = movements.setdefault(prior_state, {})
                destinations[state] = destinations.get(state, 0) + 1
            self.cases[identity] = state, binding
        return {'kind': 'decision', 'decidedOn': decisions['decidedOn'],
                'reviewerStateTransitions': movements, 'reaffirmed': reaffirmed}

    def unresolved(self, as_of):
        ranked = sorted(self.streaks, key=lambda identity: (
            self.streaks[identity][0], -self.streaks[identity][1], identity))
        rows = []
        for identity in ranked[:self.limit]:
            first, observations = self.streaks[identity]
            state, binding = self.cases[identity]
            rows.append({'caseId': identity, 'evidenceSha256': binding, 'state': state,
                         'observedSince': first.isoformat(), 'observedDays': (as_of - first).days,
                         'preparedRounds': observations})
        return {'total': len(ranked), 'limit': self.limit, 'cases': rows}


def metadata_evidence(repo, audit, app, git_env):
    if app not in audit['catalog']['verifiedIds']:
        return None, {}
    for client in audit['clients']:
        if client['AppId'] == app:
            return 'reviewAudit', client['after']
    catalog = OfflineCatalog(repo, audit['catalog']['commit'], git_env=git_env)
    clients = catalog.partition(True)['Applications']
    (row, fields), = app_metadata(catalog, discovery_attributes(clients, (app,)), {})
    return row['metadataBasis'], fields


class MetadataHistory:
    def __init__(self, app, field):
        self.app = app
        self.fields = (field,) if field else audit_tool.FIELDS
        self.evidence_pin = None
        self.basis = None
        self.evidence = {}
        self.statuses = {}

    def prepared(self, repo, audit, pin, git_env):
        basis, evidence = metadata_evidence(repo, audit, self.app, git_env)
        fields = {field: evidence[field] for field in self.fields} if basis else {}
        transitions = None
        if self.evidence_pin is not None:
            changes = {}
            for field in self.evidence.keys() & fields.keys():
                delta = compare_tool.compare_field(self.evidence[field], fields[field])
                if delta is not None:
                    kind = delta['valueChange']
                    changes[field] = 'claimSetOnly' if kind == 'unchanged' else kind
            transitions = {
                'previousPreparedBundleSha256': self.evidence_pin,
                'cohort': ('entered' if basis else 'left') if bool(basis) != bool(self.basis) else 'unchanged',
                'basisChanged': bool(self.basis and basis and self.basis != basis),
                'fields': changes,
            }
        self.evidence_pin, self.basis, self.evidence = pin, basis, fields
        self.statuses = {field: {
            'status': metadata['status'],
            'latestObservationDate': compare_tool.latest_date(metadata['claims'], 'observation'),
            'latestPublicationDate': compare_tool.latest_date(metadata['claims'], 'publication'),
        } for field, metadata in fields.items()}
        return transitions

    def snapshot(self, cases):
        return {
            'cohort': 'verified' if self.basis else 'absent',
            'metadataBasis': self.basis,
            'metadataFields': self.statuses,
            'evidenceBundleSha256': self.evidence_pin,
            'reviewerStates': {row['field']: row['state'] for row in cases
                               if row['appId'] == self.app and row['field'] in self.fields},
        }


def dated_age_bucket(day, as_of, stale_days):
    age = (as_of - date.fromisoformat(day)).days
    if age < 0:
        return 'future'
    return 'stale' if age >= stale_days else 'withinThreshold'


def prepared_review_metrics(audit, comparison, as_of):
    stale_days = comparison['reviewQueue']['staleAfterDays']
    coverage, cohort = audit['coverage'], comparison['cohort']
    fields = {}
    for field in audit_tool.FIELDS:
        observation = dict.fromkeys(('withinThreshold', 'stale', 'future', 'publicationOnly',
                                     'unclassifiedDate', 'undatedEvidence', 'noEvidence'), 0)
        publication = dict.fromkeys(('withinThreshold', 'stale', 'future', 'noPublicationDate'), 0)
        for client in audit['clients']:
            claims = client['after'][field]['claims']
            observed = compare_tool.latest_date(claims, 'observation')
            published = compare_tool.latest_date(claims, 'publication')
            if observed:
                bucket = dated_age_bucket(observed, as_of, stale_days)
            elif published:
                bucket = 'publicationOnly'
            elif compare_tool.latest_date(claims):
                bucket = 'unclassifiedDate'
            else:
                bucket = 'undatedEvidence' if claims else 'noEvidence'
            observation[bucket] += 1
            publication[dated_age_bucket(published, as_of, stale_days) if published else 'noPublicationDate'] += 1

        compared = comparison['configurationCoverage'][field]
        changes = comparison['configurationChanges'][field]
        fields[field] = {
            'statusCounts': coverage['fields'][field]['after'],
            'sharedClientTransitions': {
                'newlyDocumented': compared['newlyDocumented'],
                'lostEvidence': compared['becameUnknown'],
                'valuesChanged': compared['valuesChanged'],
                'enteredConflict': sum(row['baselineStatus'] != 'conflicting'
                                       and row['currentStatus'] == 'conflicting' for row in changes),
                'resolvedConflict': sum(row['baselineStatus'] == 'conflicting'
                                        and row['currentStatus'] == 'observed' for row in changes),
                'conflictEvidenceLost': sum(row['baselineStatus'] == 'conflicting'
                                            and row['currentStatus'] == 'unknown' for row in changes),
            },
            'latestObservationAge': observation,
            'latestPublicationAge': publication,
        }
    return {
        'kind': 'prepared', 'staleAfterDays': stale_days, 'auditedApps': coverage['clients'],
        'baselineAuditSha256': comparison['baseline']['auditSha256'],
        'comparisonCohort': {'shared': cohort['sharedClients'], 'entered': len(cohort['enteredClients']),
                             'left': len(cohort['exitedClients'])},
        'fields': fields,
    }


def decision_review_metrics(cases, decisions):
    states = {row['caseId']: row['state'] for row in cases}
    movements = {}
    reaffirmed = 0
    for row in decisions['decisions']:
        old, new = states[row['caseId']], row['state']
        if old == new:
            reaffirmed += 1
        else:
            destinations = movements.setdefault(old, {})
            destinations[new] = destinations.get(new, 0) + 1
    return {'kind': 'decision', 'decidedOn': decisions['decidedOn'],
            'reviewerActions': len(decisions['decisions']), 'reviewerStateTransitions': movements,
            'reaffirmed': reaffirmed}


CHAIN_REPORT_FORMATS = {
    'replay.json': 'TokenForgeCatalogReviewChainReplay',
    'case-progress.json': 'TokenForgeCatalogReviewChainCaseProgress',
    'review-metrics.json': 'TokenForgeCatalogReviewChainMetrics',
    'metadata-history.json': 'TokenForgeCatalogReviewChainMetadataHistory',
}
OPTIONAL_CHAIN_REPORT = 'metadata-history.json'
CHAIN_REPORT_MANIFEST = 'TokenForgeCatalogReviewChainReportManifest'


def replay_chain(catalog_repo, rounds, *, case_progress=False, case_history=None, metadata_app=None, metadata_field=None,
                 review_metrics=False, git_env=None):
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


def exact_case_round(case, prior, decisions, targeted, pins):
    state = case['state'] if case is not None else None
    binding = case['evidenceSha256'] if case is not None else None
    prior_state = prior['state'] if prior is not None else None
    prior_binding = prior['evidenceSha256'] if prior is not None else None
    result = dict(pins, present=case is not None, state=state, evidenceSha256=binding)
    if decisions is not None:
        return dict(result, kind='decision', decidedOn=decisions['decidedOn'],
                    targeted=targeted, reaffirmed=targeted and state == prior_state)
    changed = prior_binding is not None and binding is not None and binding != prior_binding
    return dict(result, kind='prepared', evidenceChanged=changed,
                reopened=state == 'open' and (
                    prior_state in ('cleared', 'outsideCurrentCohort')
                    or (changed and prior_state != 'open')))


def replay_chain_reports(catalog_repo, rounds, names, *, case_history=None, metadata_app=None, metadata_field=None,
                         git_env=None):
    catalog_repo = Path(catalog_repo).absolute()
    git_env = dict(os.environ if git_env is None else git_env)
    inventory_commit, catalog_inventory = None, None

    def load_inventory(catalog):
        nonlocal inventory_commit, catalog_inventory
        if catalog.commit != inventory_commit:
            catalog_inventory = None
            catalog_inventory = audit_tool._build_token_inventory_with_catalog(catalog)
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
        verified = _verify_bundle(root, pin, audit_verifier=verifier, plan_limit=MAX_RECEIPT)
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
            _replay_audit(catalog_repo, root, pin, receipt, git_env=git_env, load_inventory=load_inventory,
                          verified=verified)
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


def report_chain(args, rounds):
    output = args.output.parent.resolve(strict=True) / args.output.name
    if any(output.is_relative_to(Path(root).resolve()) for root, _ in rounds):
        raise ReviewInputError('Chain report output cannot be inside a source round')
    names = tuple(CHAIN_REPORT_FORMATS)
    if args.metadata_app is None:
        names = tuple(name for name in names if name != OPTIONAL_CHAIN_REPORT)

    def write_reports(stage):
        with chain_catalog(args) as (repo, env):
            reports = replay_chain_reports(repo, rounds, names, metadata_app=args.metadata_app,
                                           metadata_field=args.metadata_field, git_env=env)
        files = {}
        for name, report in reports.items():
            raw = encoded(report)
            private_write(stage / name, raw)
            files[name] = digest(raw)
        sources = [{'bundleSha256': row['bundleSha256'], 'catalogCommit': row['catalogCommit']}
                   for row in reports['replay.json']['rounds']]
        manifest = canonical({'format': CHAIN_REPORT_MANIFEST, 'schemaVersion': 1,
                              'files': files, 'rounds': sources})
        private_write(stage / 'manifest.json', manifest)
        return {'format': 'TokenForgeCatalogReviewChainReport', 'schemaVersion': 1,
                'manifest': 'manifest.json', 'manifestSha256': digest(manifest)}

    return output_transaction(output, write_reports)


@contextmanager
def open_report_directory(path):
    # Anchor file opens and enumeration to one directory, with no symlink traversal.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root, *parts = path.absolute().parts
    directory = os.open(root, flags)
    try:
        for part in parts:
            child = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        yield directory
    finally:
        os.close(directory)


def reject_sparse_report(stream, info):
    # Preallocated unwritten extents can still be reported as holes.
    if info.st_size == 0 or not hasattr(os, 'SEEK_HOLE'):
        return
    try:
        hole = os.lseek(stream.fileno(), 0, os.SEEK_HOLE)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP, errno.ENOSYS):
            raise
    else:
        if hole < info.st_size:
            raise ReviewInputError('Report bundle files must not contain sparse holes')
    finally:
        stream.seek(0)


def verify_report_file(directory, name, pin, *, read_manifest=False):
    with open_evidence(name, None, dir_fd=directory) as stream:
        info = os.fstat(stream.fileno())
        reject_sparse_report(stream, info)
        remaining = info.st_size
        checksum = hashlib.sha256()
        while remaining:
            chunk = stream.read(min(HASH_CHUNK_BYTES, remaining))
            if not chunk:
                break
            checksum.update(chunk)
            remaining -= len(chunk)
        if remaining or stream.read(1):
            raise ReviewInputError('Report bundle file changed size during verification')
        require_digest(checksum.hexdigest(), pin)
        if read_manifest:
            # Allocate only after verifying the pin, and authenticate the bytes
            # that will actually be parsed in case the descriptor was modified.
            stream.seek(0)
            raw = stream.read(info.st_size)
            if len(raw) != info.st_size or stream.read(1):
                raise ReviewInputError('Report bundle file changed size during verification')
            require_digest(digest(raw), pin)
            return raw


def verify_chain_report(path, pin):
    if not SHA256.fullmatch(pin):
        raise ReviewInputError('Expected an exact manifest SHA-256 pin')
    with open_report_directory(path) as directory:
        raw = verify_report_file(directory, 'manifest.json', pin, read_manifest=True)
        try:
            manifest = decode(raw.decode('utf-8'))
        except (ValueError, RecursionError) as exc:
            raise ReviewInputError('Report manifest must be strict UTF-8 JSON with unique keys') from exc
        validate_header(manifest, CHAIN_REPORT_MANIFEST, {'files', 'rounds'})
        files = manifest['files']
        required = CHAIN_REPORT_FORMATS.keys() - {OPTIONAL_CHAIN_REPORT}
        if (not isinstance(files, dict) or not required <= files.keys() <= CHAIN_REPORT_FORMATS.keys()
                or any(not isinstance(value, str) or not SHA256.fullmatch(value) for value in files.values())):
            raise ReviewInputError('Report manifest requires the standard filenames and exact file pins')
        rounds = manifest['rounds']
        if not isinstance(rounds, list) or not rounds:
            raise ReviewInputError('Report manifest requires a nonempty ordered rounds array')
        seen = set()
        for row in rounds:
            if (not isinstance(row, dict) or row.keys() != {'bundleSha256', 'catalogCommit'}
                    or not isinstance(row['bundleSha256'], str) or not SHA256.fullmatch(row['bundleSha256'])
                    or not isinstance(row['catalogCommit'], str) or not re.fullmatch(r'[a-f0-9]{40}', row['catalogCommit'])
                    or row['bundleSha256'] in seen):
                raise ReviewInputError('Report manifest requires distinct round pins and full catalog commits')
            seen.add(row['bundleSha256'])

        missing = {'manifest.json', *files}
        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.name not in missing or not entry.is_file(follow_symlinks=False):
                    raise ReviewInputError('Report directory contains unexpected or non-regular entries')
                missing.remove(entry.name)
        if missing:
            raise ReviewInputError('Report directory is missing manifest-listed files')
        for name, expected in files.items():
            verify_report_file(directory, name, expected)

    return {'manifest': 'manifest.json', 'manifestSha256': pin, 'files': files,
            'roundCount': len(rounds), 'rounds': rounds}


def export_directory(path):
    absolute = path.absolute()
    for directory in (*reversed(absolute.parents), absolute):
        if not stat.S_ISDIR(directory.lstat().st_mode):
            raise ReviewInputError('Chain export paths must use real directories without symlinks')
    return absolute.resolve(strict=True)


def stream_catalog_git(git, env, command, limit, consume, *, stdin=subprocess.DEVNULL):
    deadline = monotonic() + PACK_GIT_TIMEOUT
    with subprocess.Popen([*git, *command], env=env, stdin=stdin,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            size = 0
            with DefaultSelector() as selector:
                selector.register(process.stdout, EVENT_READ)
                while True:
                    remaining = deadline - monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise ReviewInputError('Catalog pack Git operation timed out')
                    chunk = process.stdout.read1(min(HASH_CHUNK_BYTES, limit - size + 1))
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > limit:
                        raise ReviewInputError('Catalog pack Git output exceeds its size limit')
                    consume(chunk)
            if process.wait(timeout=max(0, deadline - monotonic())):
                raise ReviewInputError('Catalog pack requires readable local Git objects')
        finally:
            if process.poll() is None:
                process.kill()


def isolated_catalog_git_environment():
    env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_LAZY_FETCH='1',
               GIT_ALLOW_PROTOCOL='', GIT_TERMINAL_PROMPT='0')
    return env


@contextmanager
def import_catalog_pack(path, pin):
    if not SHA256.fullmatch(pin):
        raise ReviewInputError('Catalog pack requires a lowercase SHA-256 pin')
    with TemporaryDirectory(prefix='tokenforge-catalog-') as scratch:
        repo = Path(scratch) / 'catalog.git'
        env = isolated_catalog_git_environment()
        with TemporaryFile(dir=scratch) as staged:
            try:
                actual, size = file_digest(path, MAX_PACK_BYTES, destination=staged)
            except (OSError, ReviewInputError) as exc:
                raise ReviewInputError('Catalog pack must be a readable bounded regular file; check input and TMPDIR') from exc
            if actual != pin:
                raise ReviewInputError('Catalog pack SHA-256 does not match its independent pin')
            staged.seek(0)
            header = os.pread(staged.fileno(), 12, 0)
            if size < 32 or header[:8] != b'PACK\x00\x00\x00\x02':
                raise ReviewInputError('Catalog pack has an invalid Git pack header')
            if not 1 <= int.from_bytes(header[8:], 'big') <= MAX_PACK_OBJECTS:
                raise ReviewInputError('Catalog pack exceeds its object count limit or is empty')
            options = dict(env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=True, timeout=PACK_GIT_TIMEOUT)
            try:
                subprocess.run(['git', 'init', '--quiet', '--bare', '--object-format=sha1', '--template=', repo],
                               stdin=subprocess.DEVNULL, **options)
            except (OSError, subprocess.SubprocessError) as exc:
                raise ReviewInputError('Could not initialize the temporary catalog; check Git and TMPDIR') from exc
            try:
                subprocess.run(['git', '-C', repo, '-c', 'pack.threads=1',
                                'index-pack', '--stdin', '--fsck-objects'], stdin=staged, **options)
            except (OSError, subprocess.SubprocessError) as exc:
                raise ReviewInputError('Could not index the catalog pack; check that the export is complete and TMPDIR has space') from exc
        yield repo, env


def write_catalog_pack(repo, commits, target, *, git_env):
    git = ['git', '--no-replace-objects', '-c', 'protocol.allow=never', '-C', str(repo)]

    def read(*command, data=None):
        result = subprocess.run([*git, *command], env=git_env, input=data, capture_output=True, timeout=30)
        if result.returncode:
            raise ReviewInputError('Catalog pack requires readable local Git objects')
        return result.stdout

    if read('rev-parse', '--show-object-format').strip() != b'sha1':
        raise ReviewInputError('Catalog pack requires a SHA-1 Git repository')
    objects = set()
    fixed_paths = set(CATALOG_PATHS)
    for commit in commits:
        objects.update((commit.encode('ascii'), read('rev-parse', f'{commit}^{{tree}}').strip()))
        listing = bytearray()
        stream_catalog_git(git, git_env, ('ls-tree', '-r', '-t', '-z', '--full-tree', commit),
                           MAX_TREE_LIST_BYTES, listing.extend)
        for entry in listing.split(b'\0')[:-1]:
            metadata, raw_path = entry.split(b'\t', 1)
            mode, kind, oid = metadata.split()
            path = raw_path.decode('utf-8', errors='surrogateescape')
            if kind == b'tree' or (kind == b'blob' and mode in (b'100644', b'100755') and (
                    path in fixed_paths or WEEKLY_SCOPE_PATH.fullmatch(path) or SUPPLEMENTAL_SCOPE_PATH.fullmatch(path))):
                objects.add(bytes(oid))
                if len(objects) > MAX_PACK_OBJECTS:
                    raise ReviewInputError('Catalog pack exceeds its object count limit')
        if len(objects) > MAX_PACK_OBJECTS:
            raise ReviewInputError('Catalog pack exceeds its object count limit')

    ordered = sorted(objects)
    object_list = b'\n'.join(ordered) + b'\n'
    info = read('cat-file', '--batch-check=%(objectname) %(objectsize)', data=object_list).splitlines()
    size = 0
    for oid, row in zip(ordered, info, strict=True):
        actual, length = row.split()
        if actual != oid or not length.isdigit():
            raise ReviewInputError('Catalog pack requires readable local Git objects')
        size += int(length)
        if size > MAX_PACK_BYTES:
            raise ReviewInputError('Catalog pack exceeds its uncompressed size limit')

    checksum = hashlib.sha256()
    with TemporaryFile(dir=target.parent) as source, open_private_output(target) as output:
        source.write(object_list)
        source.seek(0)

        def write(chunk):
            output.write(chunk)
            checksum.update(chunk)

        # An explicit object list avoids traversing commit parents or tree entries.
        stream_catalog_git(git, git_env, ('pack-objects', '--stdout', '--window=0', '--threads=1',
                                         '--compression=6', '--no-reuse-object', '--no-reuse-delta'),
                           MAX_PACK_BYTES, write, stdin=source)
    return checksum.hexdigest()


def export_chain(catalog_repo, rounds, output, *, include_catalog=False):
    rounds = [(export_directory(Path(root)), pin) for root, pin in rounds]
    output = export_directory(output.parent) / output.name
    if any(output.is_relative_to(root) for root, _ in rounds):
        raise ReviewInputError('Chain export cannot be inside a source round')
    entries = [{'path': f'round-{index:04d}', 'sha256': pin}
               for index, (_, pin) in enumerate(rounds, start=1)]
    manifest = canonical({'format': 'TokenForgeCatalogReviewChainManifest', 'schemaVersion': 1,
                          'rounds': entries})
    if len(manifest) > MAX_RECEIPT:
        raise ReviewInputError('Chain export manifest exceeds its size limit')

    def pack(stage):
        git_env = isolated_catalog_git_environment() if include_catalog else None
        replay = replay_chain(catalog_repo, rounds, git_env=git_env)
        for (root, pin), entry in zip(rounds, entries):
            export_directory(root)
            target = stage / entry['path']
            target.mkdir(mode=0o700)
            copy_evidence(root / 'BUNDLE.json', target / 'BUNDLE.json', MAX_RECEIPT, pin)
            # The replay admitted this exact receipt and every inventory name.
            receipt = decode(file_bytes(target / 'BUNDLE.json', MAX_RECEIPT, pin))
            remaining = MAX_BUNDLE
            for name, expected in sorted(receipt['files'].items()):
                source, destination = root / name, target / name
                if source.parent != root:
                    export_directory(source.parent)
                    destination.parent.mkdir(mode=0o700, exist_ok=True)
                remaining -= copy_evidence(source, destination, min(MAX_FILE, remaining), expected)
        private_write(stage / 'chain.json', manifest)
        commits = sorted({row['catalogCommit'] for row in replay['rounds']})
        summary = {'format': 'TokenForgeCatalogReviewChainExport', 'schemaVersion': 1,
                   'manifest': 'chain.json', 'manifestSha256': digest(manifest), 'rounds': entries,
                   'catalogCommits': commits}
        if include_catalog:
            summary['catalogPack'] = 'catalog.pack'
            summary['catalogPackSha256'] = write_catalog_pack(catalog_repo, commits, stage / 'catalog.pack',
                                                             git_env=git_env)
        return summary

    return output_transaction(output, pack)


def state_counts(rows):
    return {state: sum(row['state'] == state for row in rows) for state in sorted(CASE_STATES)}


def eligible_audience_claims(case, as_of, after=None):
    if (case['field'] != 'SignInAudience' or case['reason'] != 'conflict'
            or case['state'] in ('cleared', 'outsideCurrentCohort')):
        return {}
    observed = [claim for claim in case['metadata']['claims']
                if claim['source'].get('evidenceDateKind') == 'observation']
    if not observed:
        return {}
    latest = max(plain_date(claim['source']['evidenceDate']) for claim in observed)
    if latest > as_of or (after is not None and latest <= after):
        return {}
    latest_claims = [claim for claim in observed if claim['source']['evidenceDate'] == latest.isoformat()]
    if len({claim['value'] for claim in latest_claims}) != 1:
        return {}
    return {digest(canonical(claim)): claim for claim in latest_claims
            if claim['value'] in audit_tool.AUDIENCES
            and claim['source']['kind'] == 'approvedDirectoryReadback'
            and claim['source'].get('locator') == 'signInAudience'
            and claim['source'].get('recordKind') in ('applicationRegistration', 'applicationBackedServicePrincipal')
            and isinstance(claim['source'].get('sha256'), str) and SHA256.fullmatch(claim['source']['sha256'])}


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
    comparison = compare_tool.summarize(baseline, current, baseline_pin, digest(current_raw),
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


def apply_review_decisions(cases, decisions, bundle_pin, as_of):
    validate_header(decisions, 'TokenForgeCatalogReviewDecisions', {'bundleSha256', 'decidedOn', 'decisions'})
    decided_on = plain_date(decisions['decidedOn'])
    if (decisions['bundleSha256'] != bundle_pin or not isinstance(decisions['decisions'], list)
            or decided_on < as_of):
        raise ReviewInputError('Decisions must target the exact input bundle')
    by_id = {row['caseId']: dict(row) for row in cases}
    seen = set()
    for decision in decisions['decisions']:
        if not isinstance(decision, dict) or decision.keys() != {'caseId', 'evidenceSha256', 'state', 'reason'}:
            raise ReviewInputError('Invalid review decision')
        identity = decision['caseId']
        case = by_id.get(identity)
        if (identity in seen or case is None or case['state'] in ('cleared', 'outsideCurrentCohort')
                or decision['evidenceSha256'] != case['evidenceSha256']
                or decision['state'] not in ('acknowledged', 'needsFollowup', 'open')
                or not isinstance(decision['reason'], str) or not 0 < len(decision['reason'].strip()) <= 512):
            raise ReviewInputError('Review decision is stale, duplicated or malformed')
        if case['history'] and decided_on < plain_date(case['history'][-1]['decidedOn']):
            raise ReviewInputError('A decision cannot predate the last review of the case')
        seen.add(identity)
        case['state'] = decision['state']
        case['history'] = [*case['history'], {**decision, 'decidedOn': decisions['decidedOn'],
                           'bundleSha256': bundle_pin}]
    return list(by_id.values())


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


def browse(args, receipt, cases):
    result = {'catalogCommit': receipt['catalogCommit'], 'bundleSha256': args.bundle_sha256}
    if args.case_id:
        if len(args.case_id) == 1:
            case_id = args.case_id[0]
            result['case'] = next((row for row in cases if row['caseId'] == case_id), None)
        else:
            by_id = {row['caseId']: row for row in cases}
            result['cases'] = [by_id.get(case_id) for case_id in args.case_id]
        return result
    filtered = [row for row in cases if
                (row['state'] == args.state if args.state else row['state'] not in ('cleared', 'outsideCurrentCohort'))
                and (args.reason is None or row['reason'] == args.reason)
                and (args.field is None or row['field'] == args.field)]
    eligible = {}
    if args.actionable:
        plan = decode(file_bytes(args.bundle / 'plan.json', MAX_RECEIPT, receipt['files']['plan.json']))
        as_of = plain_date(plan['asOf'])
        dates = {}
        if args.previous_candidate:
            staging = import_module('Stage-TokenForgeCatalogAudienceReview')
            _, prior = staging.previous_review(args.previous_candidate, args.previous_candidate_sha256, receipt)
            dates = {app: plain_date(entry['reviewedValue']['source']['evidenceDate']) for app, entry in prior.items()}
        eligible = {row['caseId']: sorted(eligible_audience_claims(row, as_of, dates.get(row['appId'])))
                    for row in filtered}
        filtered = [row for row in filtered if eligible[row['caseId']]]
    page = filtered[args.offset:args.offset + args.limit]
    result.update(count=len(filtered), offset=args.offset,
                  nextOffset=args.offset + len(page) if args.offset + len(page) < len(filtered) else None,
                  cases=[{'caseId': row['caseId'], 'evidenceSha256': row['evidenceSha256'],
                          'state': row['state'], 'reason': row['reason'],
                          'latestObservationDate': row['latestObservationDate'],
                          'claimCount': len(row['metadata']['claims']),
                          **({'eligibleClaimSha256': eligible[row['caseId']]} if args.actionable else {})} for row in page])
    return result


def add_chain_inputs(parser):
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--round', action='append', nargs=2, metavar=('PATH', 'SHA256'),
                        help='Supply each pinned round in order, including review-only rounds')
    inputs.add_argument('--chain-manifest', type=Path, metavar='PATH',
                        help='Read the ordered round paths and pins from a local manifest')
    parser.add_argument('--chain-manifest-sha256', metavar='SHA256', help='Independent pin for the manifest bytes')


def add_chain_catalog_inputs(parser):
    add_chain_inputs(parser)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--catalog-repo', type=Path, help='Use a local catalog repository (default: current directory)')
    source.add_argument('--catalog-pack', type=Path, metavar='PATH', help='Import a pinned offline catalog object pack')
    parser.add_argument('--catalog-pack-sha256', metavar='SHA256', help='Independent pin for the catalog pack bytes')


def chain_catalog(args):
    if args.catalog_pack is None:
        return nullcontext((args.catalog_repo or Path('.'), None))
    return import_catalog_pack(args.catalog_pack, args.catalog_pack_sha256)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    draft = commands.add_parser('draft-plan', allow_abbrev=False,
                                help='Verify explicit local input pins and print a review plan')
    draft.add_argument('--catalog-commit', required=True, help='Full locally available catalog commit ID')
    draft.add_argument('--catalog-repo', type=Path, default=Path('.'), help='Local Git repository (default: current directory)')
    draft.add_argument('--input-dir', type=Path, default=Path('.'), help='Directory of named inputs (default: current directory)')
    draft.add_argument('--as-of', required=True, metavar='YYYY-MM-DD')
    draft.add_argument('--stale-after-days', type=int, default=365, help='Stale threshold in days (default: 365)')
    for flag, help_text in (
            ('microsoft-table', 'Pinned Microsoft Learn table'),
            ('reviewed-configuration', 'Pinned reviewed configuration manifest'),
            ('approved-configuration-readback', 'Pinned approved configuration readback'),
            ('approved-grant-audit', 'Pinned approved grant audit (repeatable)')):
        draft.add_argument(f'--{flag}', action='append', nargs=2, metavar=('FILE', 'SHA256'),
                           default=[], help=help_text)
    draft.add_argument('--same-tenant', action='store_true', help='Attest that all supplied grant audits are from one tenant')
    draft.add_argument('--include-grant-only-pairs', action='store_true')
    start = commands.add_parser('prepare', help='Create a new private catalog review round')
    start.add_argument('--catalog-repo', type=Path, default=Path('.'))
    start.add_argument('--plan', type=Path, required=True)
    start.add_argument('--plan-sha256', required=True)
    start.add_argument('--output', type=Path, required=True)
    baseline = start.add_mutually_exclusive_group(required=True)
    baseline.add_argument('--baseline', type=Path)
    baseline.add_argument('--previous', type=Path)
    for name in ('baseline', 'previous'):
        start.add_argument(f'--{name}-sha256')
    chain = commands.add_parser('replay-chain', help='Replay audits and review decisions across a complete pinned history')
    report = commands.add_parser('report-chain', help='Write a private report bundle from a fully verified chain')
    for target in (chain, report):
        add_chain_catalog_inputs(target)
        target.add_argument('--metadata-field', choices=audit_tool.FIELDS, help='Limit metadata history to one field')
    report.add_argument('--metadata-app', metavar='APP_ID', help='Include the exact verified metadata history of an app')
    report.add_argument('--output', type=Path, required=True)
    verify_report = commands.add_parser('verify-chain-report', help='Verify a report bundle against its manifest pin')
    verify_report.add_argument('--report-directory', type=Path, required=True, metavar='DIR')
    verify_report.add_argument('--manifest-sha256', required=True, metavar='SHA256')
    mode = chain.add_mutually_exclusive_group()
    mode.add_argument('--case-progress', action='store_true',
                      help='Report case movement and ranked unresolved evidence after full replay')
    mode.add_argument('--case-history', action='append', metavar='CASE_ID',
                      help=f'Report exact private case histories after full replay (up to {MAX_CASE_LOOKUPS})')
    mode.add_argument('--metadata-app', metavar='APP_ID', help='Report the exact verified metadata history of an app')
    mode.add_argument('--review-metrics', action='store_true', help='Report aggregate metrics after full local replay')
    export = commands.add_parser('export-chain', help='Pack a fully replayed chain into a new private directory')
    add_chain_inputs(export)
    export.add_argument('--catalog-repo', type=Path, default=Path('.'))
    export.add_argument('--output', type=Path, required=True)
    export.add_argument('--include-catalog', action='store_true', help='Include a pinned offline catalog object pack')
    for command, help_text in (('verify', 'Verify a private bundle from an independent manifest pin'),
                               ('replay', 'Reproduce the audit from a pinned bundle and local catalog'),
                               ('cases', 'Browse paged cases or read exact cases with their evidence'),
                               ('draft-decisions', 'Draft explicit decisions for a verified private bundle'),
                               ('review', 'Apply pinned decisions into a new immutable bundle')):
        target = commands.add_parser(command, help=help_text)
        target.add_argument('--bundle', type=Path, required=True)
        target.add_argument('--bundle-sha256', required=True)
        if command == 'replay':
            target.add_argument('--catalog-repo', type=Path, default=Path('.'))
        elif command == 'draft-decisions':
            target.add_argument('--decided-on', required=True, metavar='YYYY-MM-DD')
            target.add_argument('--decision', action='append', nargs=3, required=True,
                                metavar=('CASE_ID', 'STATE', 'REASON'),
                                help=f'Supply an explicit decision, repeatable up to {MAX_DRAFT_DECISIONS} times')
        elif command == 'review':
            target.add_argument('--decisions', type=Path, required=True)
            target.add_argument('--decisions-sha256', required=True)
            target.add_argument('--output', type=Path, required=True)
        elif command == 'cases':
            target.add_argument('--case-id', action='append',
                                help=f'Look up an exact case ID, repeatable up to {MAX_CASE_LOOKUPS} times')
            target.add_argument('--state', choices=sorted(CASE_STATES))
            target.add_argument('--reason', choices=CASE_REASONS)
            target.add_argument('--actionable', action='store_true', help='List audience cases with an eligible dated readback')
            target.add_argument('--previous-candidate', type=Path, help='Exclude decisions already evidenced in this candidate')
            target.add_argument('--previous-candidate-sha256')
            target.add_argument('--field', choices=audit_tool.FIELDS)
            target.add_argument('--offset', type=int)
            target.add_argument('--limit', type=int)
    args = parser.parse_args()
    chain_parser = {'replay-chain': chain, 'report-chain': report, 'export-chain': export}.get(args.command)
    if args.command in ('replay-chain', 'report-chain'):
        if args.command == 'replay-chain' and args.case_history is not None:
            if len(args.case_history) > MAX_CASE_LOOKUPS:
                chain.error(f'Supply 1 to {MAX_CASE_LOOKUPS} --case-history values')
            for case_id in args.case_history:
                app, _, field = case_id.partition('/')
                if not app_id_is_canonical(app) or field not in audit_tool.FIELDS:
                    chain.error('--case-history requires canonical AppId/Field case IDs')
        if args.command == 'replay-chain' and args.review_metrics and args.metadata_field is not None:
            chain.error('--review-metrics is incompatible with --metadata-field')
        if (args.catalog_pack is None) != (args.catalog_pack_sha256 is None):
            chain_parser.error('Supply --catalog-pack with --catalog-pack-sha256')
        if args.metadata_app is not None and not app_id_is_canonical(args.metadata_app):
            chain_parser.error('--metadata-app requires a canonical nonzero AppId')
        if args.metadata_field is not None and args.metadata_app is None:
            chain_parser.error('--metadata-field requires --metadata-app')
    if chain_parser is not None and (args.chain_manifest is None) != (args.chain_manifest_sha256 is None):
        chain_parser.error('Supply --chain-manifest with --chain-manifest-sha256')
    if args.command == 'draft-decisions' and len(args.decision) > MAX_DRAFT_DECISIONS:
        parser.error(f'Supply 1 to {MAX_DRAFT_DECISIONS} --decision values')
    if args.command == 'prepare':
        for name in ('baseline', 'previous'):
            if bool(getattr(args, name)) != bool(getattr(args, name + '_sha256')):
                parser.error(f'Supply --{name} with --{name}-sha256')
    if args.command == 'cases':
        if args.case_id == ['']:
            args.case_id = None
        if args.case_id and len(args.case_id) > 1:
            if len(args.case_id) > MAX_CASE_LOOKUPS or '' in args.case_id:
                parser.error(f'Supply 1 to {MAX_CASE_LOOKUPS} non-empty --case-id values')
            if args.offset is not None or args.limit is not None:
                parser.error('Batch --case-id lookups do not accept pagination')
            if args.previous_candidate is not None or args.previous_candidate_sha256 is not None:
                parser.error('Batch --case-id lookups do not accept previous candidate options')
        args.offset = 0 if args.offset is None else args.offset
        args.limit = 25 if args.limit is None else args.limit
        if not 1 <= args.limit <= 100 or args.offset < 0:
            parser.error('Use a limit from 1 to 100 and a non-negative offset')
        if (bool(args.previous_candidate) != bool(args.previous_candidate_sha256)
                or (args.previous_candidate and not args.actionable)):
            parser.error('Use --actionable with both previous candidate options')
        if args.case_id and (args.state or args.reason or args.field or args.actionable
                             or args.offset or args.limit != 25):
            parser.error('Use --case-id alone for exact case details')
    try:
        if chain_parser is not None:
            if args.command == 'export-chain' and args.chain_manifest is not None:
                export_directory(args.chain_manifest.parent)
            rounds = args.round if args.round else read_chain_manifest(args.chain_manifest, args.chain_manifest_sha256)
            if args.command == 'export-chain':
                summary = export_chain(args.catalog_repo, rounds, args.output, include_catalog=args.include_catalog)
            elif args.command == 'report-chain':
                summary = report_chain(args, rounds)
            else:
                with chain_catalog(args) as (repo, env):
                    summary = replay_chain(repo, rounds, case_progress=args.case_progress,
                                           case_history=args.case_history,
                                           metadata_app=args.metadata_app, metadata_field=args.metadata_field,
                                           review_metrics=args.review_metrics, git_env=env)
        elif args.command == 'verify-chain-report':
            summary = verify_chain_report(args.report_directory, args.manifest_sha256)
        elif args.command == 'replay':
            summary = replay_bundle(args)
        elif args.command == 'draft-decisions':
            summary = draft_decisions(args)
        elif args.command == 'draft-plan':
            summary = draft_plan(args)
        elif args.command in ('verify', 'cases'):
            receipt, _, cases = verify_bundle(args.bundle, args.bundle_sha256)
            summary = browse(args, receipt, cases) if args.command == 'cases' else {
                'catalogCommit': receipt['catalogCommit'], 'bundleSha256': args.bundle_sha256,
                'caseCounts': receipt['caseCounts']}
        else:
            handler = prepare if args.command == 'prepare' else review
            summary = output_transaction(args.output, lambda stage: handler(args, stage))
        raw = encoded(summary)
        if args.command == 'draft-decisions' and len(raw) > MAX_RECEIPT:
            raise ReviewInputError('Draft decisions exceed the review file size limit')
        print(raw.decode('utf-8'), end='')
    except ReviewInputError as exc:
        parser.exit(1, f'error: {exc}\n')
    except (AttributeError, KeyError, OSError, RuntimeError, subprocess.TimeoutExpired, TypeError, ValueError):
        parser.exit(1, 'error: review inputs failed validation or output could not be created; inspect pins and output path\n')


if __name__ == '__main__':
    main()
