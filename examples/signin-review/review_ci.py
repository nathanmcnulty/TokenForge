"""Separated sign-in review jobs with an opt-in directory audit cohort."""

import base64
from collections import Counter
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import sys
from time import monotonic_ns

from candidate_metadata import AUDIENCES, PUBLISHERS, SOURCES, classify_principal, principal_url
from collect import (GRAPH_EVENTS, MAX_IDS, REPOSITORY, IncompleteCategory,
                     collect_envelope, collection_end, decode, elapsed_ms, handoff_identity, intervals,
                     pinned_catalog_app_ids, run_scope, utc)
from directory_provisioning import COVERAGE_SOURCE, scan_directory
from handoff import MAX_CIPHERTEXT, MAX_PAYLOAD, open_envelope, seal
from report import CatalogMismatch, report
from workload_http import HTTPFailure, graph_reader, request_json

MAX_ENCODED = 4 * ((MAX_CIPHERTEXT + 2) // 3)
CAPACITY_MESSAGE = 'Candidate handoff exceeds its capacity. No review issue update was generated.'


class HandoffCapacityExceeded(ValueError):
    pass


def envelope_json(value):
    return json.dumps(value, separators=(',', ':')).encode()


def labeled_row_bytes(app, label):
    # Each AppId appears once in the array and once as a map key before the colon.
    return 2 * len(envelope_json(app)) + 1 + len(envelope_json(label))


MAX_LABELED_ROW_BYTES = labeled_row_bytes(
    '00000000-0000-4000-8000-000000000001',
    [max(values, key=lambda value: len(envelope_json(value))) for values in (SOURCES, AUDIENCES, PUBLISHERS)],
)


@contextmanager
def observe_stage(stages, name, *, include_status=False):
    started = monotonic_ns()
    metrics = {}
    completed = False
    try:
        yield metrics
        completed = True
    finally:
        if include_status:
            metrics['status'] = 'completed' if completed else 'incomplete'
        stages[name] = metrics | {'elapsedMs': elapsed_ms(started)}


def write_coverage(env, end, days, coverage, catalog, *, timings=None, stages=None):
    if 'GITHUB_STEP_SUMMARY' not in env:
        return
    lines = [
        '### Graph discovery coverage', '',
        f'Requested {days} days ending at {utc(end)} (UTC, exclusive).',
        f'Published catalog commit: `{catalog}`.',
        'Provider retention is unknown. A terminal page with no rows can reflect no activity or missing retained data.',
        'Incomplete or unattempted windows prevent a review issue update.', '',
        '| Source | Start (UTC) | End (UTC, exclusive) | Result |',
        '| --- | --- | --- | --- |',
    ]
    windows = list(intervals(end, days))
    counts = {}
    ledger = {}
    for source in (*GRAPH_EVENTS, COVERAGE_SOURCE):
        counts[source] = Counter()
        ledger[source] = []
        for start, stop in windows:
            status = coverage.get((source, start, stop), 'Unattempted')
            counts[source][status] += 1
            metrics = {} if timings is None else timings.get((source, start, stop), {})
            ledger[source].append({'since': utc(start), 'until': utc(stop),
                                   'status': status} | metrics)
            lines.append(f'| {source} | {utc(start)} | {utc(stop)} | {status} |')
    with Path(env['GITHUB_STEP_SUMMARY']).open('a', encoding='ascii') as summary:
        summary.write('\n'.join(lines) + '\n')
    receipt = {'catalogCommit': catalog, 'since': utc(windows[0][0]), 'until': utc(end),
               'providerRetention': 'unknown', 'windowCounts': counts}
    print('Graph discovery coverage receipt ' + json.dumps(receipt, sort_keys=True, separators=(',', ':')))
    if timings is not None:
        detail = receipt | {'version': 1, 'windows': ledger, 'stages': stages}
        print('Graph discovery window receipt ' + json.dumps(detail, sort_keys=True, separators=(',', ':')))


def collect_job(env, *, directory=False):
    if 'TF_HANDOFF_IDENTITY' in env or 'GH_TOKEN' in env:
        raise ValueError('Unexpected issue authorization in audit job')
    catalog = handoff_identity(env)['catalogCommit']
    if directory:
        end, days = collection_end(), run_scope(env)
        coverage, timings, stages = {}, {}, {}
        sign_in_failure = None
        try:
            with observe_stage(stages, 'catalog'):
                known = pinned_catalog_app_ids(catalog)
            with observe_stage(stages, 'readerSetup'):
                get = graph_reader(env, include_directory_audit=True)
            try:
                with observe_stage(stages, 'signIns') as metrics:
                    envelope = decode(collect_envelope(env, get, known, end=end, coverage=coverage, timings=timings))
                    metrics['candidateCount'] = len(envelope['appIds'])
            except IncompleteCategory as error:
                sign_in_failure = error
            with observe_stage(stages, 'directoryProvisioning') as metrics:
                provisioned = scan_directory(get, end, days, known, coverage=coverage, timings=timings)
                metrics['candidateCount'] = len(provisioned['appIds'])
            if sign_in_failure is not None:
                raise sign_in_failure
        finally:
            write_coverage(env, end, days, coverage, catalog, timings=timings, stages=stages)
        provisioned_apps = set(provisioned['appIds'])
        envelope['directoryCoverage'] = {
            'status': 'requested-windows-terminal;retention-unknown',
            'windows': [
                {'since': window['since'], 'until': window['until'],
                 'unresolvedAppIdRows': window['counts'].get('successfulUnresolvedAppId', 0)}
                for window in provisioned['windows']
            ],
        }
    else:
        known = pinned_catalog_app_ids(catalog)
        get = graph_reader(env)
        envelope = decode(collect_envelope(env, get, known))
        provisioned_apps = set()
    handoff_stages = {}
    try:
        write_handoff(env, envelope, provisioned_apps, get, directory=directory, stages=handoff_stages)
    finally:
        if directory and 'GITHUB_STEP_SUMMARY' in env:
            start, _ = next(iter(intervals(end, days)))
            receipt = {'version': 1, 'catalogCommit': catalog, 'since': utc(start),
                       'until': utc(end), 'stages': handoff_stages}
            print('Graph discovery handoff receipt ' + json.dumps(receipt, sort_keys=True, separators=(',', ':')))


def write_handoff(env, envelope, provisioned_apps, get, *, directory, stages):
    with observe_stage(stages, 'enrichment', include_status=True) as metrics:
        metrics['lookupCount'] = 0
        enrich_candidates(env, envelope, provisioned_apps, get, metrics)
    with observe_stage(stages, 'seal', include_status=True):
        raw = envelope_json(envelope)
        ciphertext = seal(raw, env, env['TF_HANDOFF_RECIPIENT'], categories=GRAPH_EVENTS, labeled=True, directory=directory)
    with observe_stage(stages, 'write', include_status=True):
        with Path(env['GITHUB_OUTPUT']).open('a', encoding='ascii') as output:
            output.write('ciphertext=' + base64.b64encode(ciphertext).decode('ascii') + '\n')


def enrich_candidates(env, envelope, provisioned_apps, get, metrics):
    sign_in_apps = set(envelope['appIds'])
    apps = sign_in_apps | provisioned_apps
    payload_bytes = len(envelope_json(envelope | {'appIds': [], 'labels': {}}))
    # Additional rows each add a separator to the array and to the map.
    guaranteed_fit = min(MAX_IDS, max(0, (MAX_PAYLOAD - payload_bytes + 2) // (MAX_LABELED_ROW_BYTES + 2)))
    metrics.update(candidateCount=len(apps), guaranteedFitCount=guaranteed_fit,
                   payloadLimitBytes=MAX_PAYLOAD, retainedPayloadBytes=payload_bytes)
    if len(apps) > MAX_IDS or payload_bytes > MAX_PAYLOAD:
        raise HandoffCapacityExceeded(CAPACITY_MESSAGE)
    labels = {}
    for app in sorted(apps):
        metrics['lookupCount'] += 1
        try:
            principal = get(principal_url(app))
        except HTTPFailure as error:
            if error.status != 404:
                raise
            principal = None
        source = 'sign-in' if app in sign_in_apps else 'provisioning'
        if app in sign_in_apps and app in provisioned_apps:
            source = 'sign-in and provisioning'
        label = classify_principal(app, env['TF_AUDIT_TENANT_ID'], principal, source)
        if label is not None:
            payload_bytes += labeled_row_bytes(app, label) + (2 if labels else 0)
            metrics['retainedPayloadBytes'] = payload_bytes
            if payload_bytes > MAX_PAYLOAD:
                raise HandoffCapacityExceeded(CAPACITY_MESSAGE)
            labels[app] = label
    envelope.update(appIds=sorted(labels), labels=labels)


def issue_call(*args, body=None):
    if len(args) == 1 and body is None:
        method, target = 'GET', args[0]
    elif len(args) == 5 and args[:2] == ('--method', 'PATCH') and args[3:] == ('--input', '-') and isinstance(body, bytes):
        method, target = 'PATCH', args[2]
    else:
        raise ValueError('Unexpected issue operation')
    if not re.fullmatch(rf'repos/{re.escape(REPOSITORY)}/issues/[1-9][0-9]{{0,9}}', target):
        raise ValueError('Unexpected issue destination')
    token = os.environ.get('GH_TOKEN', '')
    if not re.fullmatch(r'[!-~]{1,16384}', token):
        raise ValueError('Missing issue-only workflow token')
    return request_json(
        'https://api.github.com/' + target, method=method, data=body, max_bytes=256 * 1024,
        headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/vnd.github+json',
                 'X-GitHub-Api-Version': '2022-11-28', 'Content-Type': 'application/json'},
    )


def report_job(env, identity, api=issue_call, *, directory=False):
    for key in ('ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_URL',
                'TF_AUDIT_TENANT_ID', 'TF_AUDIT_CLIENT_ID', 'TF_HANDOFF_RECIPIENT'):
        if key in env:
            raise ValueError('Unexpected audit authorization in issue job')
    handoff_identity(env)
    encoded = env['TF_HANDOFF_CIPHERTEXT']
    if not 0 < len(encoded) <= MAX_ENCODED:
        raise ValueError('Unexpected candidate ciphertext size')
    ciphertext = base64.b64decode(encoded, validate=True)
    if base64.b64encode(ciphertext).decode('ascii') != encoded:
        raise ValueError('Noncanonical candidate ciphertext encoding')
    raw = open_envelope(ciphertext, env, identity, categories=GRAPH_EVENTS, labeled=True, directory=directory)
    report(env, raw, api, categories=GRAPH_EVENTS, labeled=True, directory=directory)


if __name__ == '__main__':
    try:
        command = sys.argv[1:]
        event = os.environ.get('GITHUB_EVENT_NAME')
        if event == 'schedule':
            if command not in (['collect-directory'], ['issue-directory']):
                raise ValueError('Scheduled runs must use combined review')
        elif event != 'workflow_dispatch':
            raise ValueError('Unexpected candidate review trigger')
        if command == ['collect-directory']:
            try:
                collect_job(os.environ, directory=True)
            except HandoffCapacityExceeded:
                raise
            except Exception:
                # Transport and parser errors can contain private provider data.
                raise SystemExit('Sign-in candidate review stopped.') from None
        elif command == ['collect']:
            collect_job(os.environ)
        elif command in (['issue'], ['issue-directory']):
            report_job(os.environ, os.environ.pop('TF_HANDOFF_IDENTITY'), directory=command == ['issue-directory'])
        else:
            raise ValueError('Unexpected candidate review command')
    except CatalogMismatch as error:
        sys.exit(str(error))
    except HandoffCapacityExceeded:
        sys.exit(CAPACITY_MESSAGE)
    except (KeyError, ValueError, TypeError, AttributeError, OSError):
        sys.exit('Sign-in candidate review stopped.')
