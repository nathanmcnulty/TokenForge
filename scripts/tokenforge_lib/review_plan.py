"""Validate review plans and retain their explicitly pinned local inputs."""

from tokenforge_lib import metadata_claims
from tokenforge_offline_catalog import OfflineCatalog, decode
from tokenforge_lib.review_files import (
    FILENAME, MAX_RECEIPT, ReviewInputError, SHA256, copy_evidence, file_bytes, file_digest,
    plain_date, private_write, validate_header,
)

INPUTS = {'microsoftTable', 'reviewedConfiguration', 'approvedConfigurationReadback', 'approvedGrantAudit',
          'approvedGrantAudits'}
MAX_INTAKE = 64 * 1024 * 1024
MAX_INTAKE_FILES = 500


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
            sources = decode(file_bytes(path, metadata_claims.MAX_CONFIGURATION_BYTES, pin))['sources']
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
        limit = min(metadata_claims.MAX_CONFIGURATION_BYTES, remaining)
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
