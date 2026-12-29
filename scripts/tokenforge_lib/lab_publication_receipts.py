"""Validate and aggregate retained lab readbacks for catalog publication."""

from datetime import datetime, timezone
import json

from tokenforge_lib import appid_review_inputs as reviewer, lab_appid_readback as readback_tool, lab_files
from tokenforge_lib.json_io import is_commit, is_sha256, sha256_bytes
from tokenforge_lib.lab_state import PARTIAL_FAILURES, RUN_NAME
from tokenforge_offline_catalog import app_id_is_canonical, decode

CONTRARY_OUTCOMES = {'OwnerOutsideRegistry', 'ManagedIdentity', 'OtherPrincipalType'}


class CorruptReceipt(ValueError):
    def __init__(self, path):
        self.run = path.parent.name
        self.reason = 'CorruptReadback' if path.name == 'readback.json' else 'CorruptReceipt'
        super().__init__(f'{self.reason} in {self.run}')


def read_private(path):
    lab_files.private_path(path)
    try:
        raw, digest = reviewer.read_bytes(path)
        document = decode(raw)
    except (ValueError, RecursionError) as error:
        raise CorruptReceipt(path) from error
    if not isinstance(document, dict):
        raise CorruptReceipt(path)
    return document, digest


def read_run(run, config, now, *, index=None, empty_pins=None):
    receipt, digest = read_private(run / 'readback.json')
    fields = {'checkedAt', 'catalogCommit', 'issue', 'rows', 'failure'}
    selection = {'selectedAppIds', 'completedCount', 'issueSha256'}
    if (set(receipt) not in (fields, fields | selection) or receipt['issue'] != readback_tool.ISSUE
            or not is_commit(receipt['catalogCommit'])
            or not isinstance(receipt['rows'], list)):
        raise CorruptReceipt(run / 'readback.json')
    try:
        checked = datetime.fromisoformat(receipt['checkedAt'])
    except (TypeError, ValueError) as error:
        raise CorruptReceipt(run / 'readback.json') from error
    if checked.utcoffset() != timezone.utc.utcoffset(None) or checked > now:
        raise ValueError('Invalid worker receipt time')
    rows, failure = receipt['rows'], receipt['failure']
    legacy = set(receipt) == fields
    if legacy:
        # An older partial receipt cannot establish which ID failed or the original order.
        if failure not in (None, *PARTIAL_FAILURES) or (failure and len(rows) > 9):
            raise ValueError('Unexpected readback completion status')
        selected = [row['appId'] for row in rows]
    else:
        selected = receipt['selectedAppIds']
        if (type(receipt['completedCount']) is not int or receipt['completedCount'] != len(rows)
                or not is_sha256(receipt['issueSha256'])):
            raise ValueError('Invalid selection binding')
    if (not isinstance(selected, list) or len(selected) > 10 or not all(map(app_id_is_canonical, selected))
            or len(set(selected)) != len(selected) or (not selected and not (legacy and failure))):
        raise ValueError('Invalid worker selection')
    readback_tool.validate_rows({'rows': rows, 'failure': None if legacy else failure}, selected)

    pins = {'readback.json': digest}
    reviewable = (empty_pins is not None and legacy and failure == 'LookupFailed' and not rows
                  and type(receipt['issue']) is int and receipt['checkedAt'] == checked.isoformat())
    incomplete = None
    if (run / 'issue.json').exists():
        snapshot, pins['issue.json'] = read_private(run / 'issue.json')
        historical, updated, _ = reviewer.read_snapshot(snapshot, readback_tool.ISSUE)
        if (snapshot['issue'].get('node_id') != config['issueNodeId']
                or updated.replace(tzinfo=timezone.utc) > checked or not set(selected) <= historical.keys()
                or (not legacy and receipt['issueSha256'] != pins['issue.json'])):
            raise ValueError('Readback selection does not match its queued candidates')
        if reviewable:
            reviewable = (snapshot.keys() == {'issue'} and bool(historical)
                          and snapshot['issue'].keys() == {'number', 'html_url', 'node_id', 'updated_at', 'body'}
                          and type(snapshot['issue']['number']) is int)
    else:
        incomplete = 'IncompleteRun'
    records = readback_tool.draft_records(rows, digest, checked.date().isoformat())
    if (run / 'reviewed-draft.json').exists():
        draft, pins['reviewed-draft.json'] = read_private(run / 'reviewed-draft.json')
        expected = {'format': 'TokenForgeReviewedAppIdEvidence', 'schemaVersion': 1,
                    'issue': readback_tool.ISSUE, 'issuer': config['issuer'], 'records': records}
        if draft != expected:
            raise ValueError('Worker draft disagrees with its exact readback')
        if reviewable:
            reviewable = type(draft['schemaVersion']) is int and type(draft['issue']) is int
    else:
        incomplete = 'IncompleteRun'
    # A missing snapshot or draft takes precedence over the legacy failure.
    if legacy and failure and not incomplete:
        incomplete = 'UnboundPartial'
        if empty_pins is not None and reviewable:
            empty_pins.update(pins)
    if index is not None and not incomplete and not failure:
        index[run.name] = {
            'pins': pins,
            'summary': {key: receipt[key] for key in ('checkedAt', 'catalogCommit', 'rows')}}
    return receipt, digest, checked, records, incomplete


def index_digest(config, runs):
    # Bump the version whenever run validation or summary semantics change.
    payload = [1, config['issuer'], config['issueNodeId'], runs]
    return sha256_bytes(json.dumps(payload, sort_keys=True, allow_nan=False).encode())


def load_index(path, config, run_count):
    try:
        # Bound damaged input while allowing the cache to grow with the history.
        if lab_files.private_path(path).stat().st_size > 4096 * (run_count + 1):
            return {}
        index = decode(path.read_bytes())
        runs = index['runs']
        if isinstance(runs, dict) and index['sha256'] == index_digest(config, runs):
            return runs
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        pass
    return {}


def indexed_run(run, config, now, cached, updated):
    if cached:
        pins = cached['pins']
        summary = cached['summary']
        checked = datetime.fromisoformat(summary['checkedAt'])
        try:
            # Verify all three private files even if size and mtime are unchanged.
            if checked <= now and all(
                    reviewer.read_bytes(lab_files.private_path(run / name))[1] == pins[name]
                    for name in ('readback.json', 'issue.json', 'reviewed-draft.json')):
                updated[run.name] = cached
                digest = pins['readback.json']
                records = readback_tool.draft_records(summary['rows'], digest, checked.date().isoformat())
                return summary, digest, checked, records, None
        except (OSError, ValueError):
            # Let the normal validator classify missing, oversized or unsafe files.
            pass
    return read_run(run, config, now, index=updated)


def collect_evidence(state, config, base, current, now):
    path = state / '.run-index.json'
    runs = sorted(run for run in state.iterdir() if RUN_NAME.fullmatch(run.name))
    cached, updated = load_index(path, config, len(runs)), {}
    positive, contrary, sources, timestamps = {}, {}, {}, {}
    audiences, incomplete = {}, {}
    checked_catalogs = {base.commit}
    for run in runs:
        lab_files.private_path(run, directory=True)
        if not (run / 'readback.json').exists():
            continue
        receipt, digest, checked, records, missing = indexed_run(run, config, now, cached.get(run.name), updated)
        if receipt['catalogCommit'] not in checked_catalogs:
            base._read('merge-base', '--is-ancestor', receipt['catalogCommit'], base.commit)
            checked_catalogs.add(receipt['catalogCommit'])
        # Incomplete runs can veto a promotion but never supply positive evidence.
        for row in receipt['rows']:
            app = row['appId']
            if app not in current:
                continue
            if row['outcome'] in CONTRARY_OUTCOMES:
                contrary[app] = row['outcome']
            if row['audience'] is not None:
                audiences.setdefault(app, set()).add(row['audience'])
            if missing and row['outcome'] == 'MicrosoftOwner':
                incomplete[app] = missing
        if missing:
            continue
        for binding in records:
            app = binding['appId']
            if app in current and binding['outcome'] in ('MicrosoftOwner', 'Audience'):
                positive.setdefault(app, []).append(binding)
                sources[digest] = run.name
                timestamps[digest] = checked
    if updated != cached and not path.is_dir():
        lab_files.write_json(path, {'runs': updated, 'sha256': index_digest(config, updated)}, replace=True)
    blocked = {app: reason for app, reason in incomplete.items() if app not in positive}
    for app in list(positive):
        if app in contrary or len(audiences.get(app, ())) > 1:
            blocked[app] = contrary.get(app, 'AudienceConflict')
            del positive[app]
    return positive, sources, timestamps, blocked
