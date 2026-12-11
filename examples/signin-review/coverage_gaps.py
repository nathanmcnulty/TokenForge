"""Compare saved Graph discovery coverage receipts using local files only."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import re

from collect import (DISCOVERY_STAGES, GRAPH_EVENTS, MAX_ELAPSED_MS, MAX_IDS,
                     MAX_WINDOW_PAGES, MODES, intervals, utc)
from directory_provisioning import COVERAGE_SOURCE

SOURCES = (*GRAPH_EVENTS, COVERAGE_SOURCE)
TERMINAL = ('Terminal page', 'Terminal page, no rows', 'Terminal page, unresolved AppIds')
TIMESTAMP = r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
OFFSET = r'[+-](?:[01][0-9]|2[0-3]):[0-5][0-9]'


def timestamp(value, *, receipt=False):
    zone = 'Z' if receipt else rf'(?:Z|{OFFSET})'
    if not isinstance(value, str) or not re.fullmatch(TIMESTAMP + zone, value):
        raise ValueError('Invalid timestamp')
    return datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(timezone.utc)


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key')
        result[key] = value
    return result


def bounded_int(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def validate_detail(receipt, windows, counts):
    ledger = receipt['windows']
    if (type(receipt['version']) is not int or receipt['version'] != 1
            or not isinstance(ledger, dict) or ledger.keys() != set(SOURCES)
            or counts.keys() != ledger.keys()):
        raise ValueError('Unexpected window receipt schema')
    for source, entries in ledger.items():
        if not isinstance(entries, list) or len(entries) != len(windows):
            raise ValueError('Unexpected window ledger length')
        observed = Counter()
        for entry, (left, right) in zip(entries, windows):
            if not isinstance(entry, dict) or entry.get('since') != utc(left) or entry.get('until') != utc(right):
                raise ValueError('Unexpected window boundaries')
            status = entry.get('status')
            if not isinstance(status, str) or status not in counts[source]:
                raise ValueError('Unexpected window status')
            fields = {'since', 'until', 'status'}
            if status != 'Unattempted':
                fields |= {'elapsedMs', 'pagesReturned'}
                if (not bounded_int(entry.get('elapsedMs'), MAX_ELAPSED_MS)
                        or not bounded_int(entry.get('pagesReturned'), MAX_WINDOW_PAGES)
                        or (status in TERMINAL and entry['pagesReturned'] == 0)):
                    raise ValueError('Invalid window metrics')
            if entry.keys() != fields:
                raise ValueError('Unexpected window fields')
            observed[status] += 1
        if observed != counts[source]:
            raise ValueError('Window ledger does not match counts')

    stages = receipt['stages']
    if not isinstance(stages, dict) or stages.keys() - set(DISCOVERY_STAGES):
        raise ValueError('Unexpected discovery stages')
    for name, metrics in stages.items():
        if not isinstance(metrics, dict) or not bounded_int(metrics.get('elapsedMs'), MAX_ELAPSED_MS):
            raise ValueError('Invalid stage timing')
        fields = {'elapsedMs'}
        if name in ('signIns', 'directoryProvisioning') and 'candidateCount' in metrics:
            fields.add('candidateCount')
            if not bounded_int(metrics['candidateCount'], MAX_IDS):
                raise ValueError('Invalid candidate count')
        if metrics.keys() != fields:
            raise ValueError('Unexpected stage fields')


def receipt_span(receipt):
    fields = {'catalogCommit', 'since', 'until', 'providerRetention', 'windowCounts'}
    if not isinstance(receipt, dict) or receipt.keys() not in (fields, fields | {'version', 'windows', 'stages'}):
        raise ValueError('Unexpected receipt fields')
    pin = receipt['catalogCommit']
    if not isinstance(pin, str) or not re.fullmatch(r'[0-9a-f]{40}', pin):
        raise ValueError('Invalid catalog commit')
    if receipt['providerRetention'] != 'unknown':
        raise ValueError('Unexpected provider retention')

    start = timestamp(receipt['since'], receipt=True)
    end = timestamp(receipt['until'], receipt=True)
    duration = end - start
    if duration.days not in MODES.values() or duration.seconds:
        raise ValueError('Unexpected receipt duration')
    windows = list(intervals(end, duration.days))

    counts = receipt['windowCounts']
    if not isinstance(counts, dict) or counts.keys() - set(SOURCES):
        raise ValueError('Unexpected receipt sources')
    for statuses in counts.values():
        if not isinstance(statuses, dict):
            raise ValueError('Invalid window counts')
        for status, count in statuses.items():
            if status not in (*TERMINAL, 'Unattempted') and not re.fullmatch(
                r'Incomplete traversal(?: \(HTTP [345][0-9]{2}\))?', status,
            ):
                raise ValueError('Unknown window status')
            if type(count) is not int or count <= 0:
                raise ValueError('Invalid window count')
        if sum(statuses.values()) != len(windows):
            raise ValueError('Window counts do not match requested UTC windows')
    if 'version' in receipt:
        validate_detail(receipt, windows, counts)
    return start, end


def span(start, end):
    return {'since': utc(start), 'until': utc(end)}


def uncovered(start, end, terminal_spans):
    cursor = start
    for left, right in sorted(terminal_spans):
        left, right = max(start, left), min(end, right)
        if right <= left or right <= cursor:
            continue
        if cursor < left:
            yield span(cursor, left)
        cursor = right
    if cursor < end:
        yield span(cursor, end)


def compare(start, end, receipts):
    spans = {source: [] for source in SOURCES}
    evidence = []
    for receipt, (left, right) in receipts:
        counts = receipt['windowCounts']
        evidence.append(receipt | {
            'missingSources': [source for source in SOURCES if source not in counts],
        })
        for source, statuses in counts.items():
            if 'windows' in receipt:
                spans[source].extend(
                    (timestamp(entry['since'], receipt=True), timestamp(entry['until'], receipt=True))
                    for entry in receipt['windows'][source] if entry['status'] in TERMINAL
                )
            elif all(status in TERMINAL for status in statuses):
                spans[source].append((left, right))
    return span(start, end) | {
        'providerRetention': 'unknown',
        'uncovered': {source: list(uncovered(start, end, spans[source])) for source in SOURCES},
        'receipts': evidence,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--since', required=True, help='Inclusive timestamp with a UTC offset or Z')
    parser.add_argument('--until', required=True, help='Exclusive timestamp with a UTC offset or Z')
    parser.add_argument('receipts', nargs='+', type=Path, metavar='RECEIPT')
    args = parser.parse_args()
    try:
        start, end = timestamp(args.since), timestamp(args.until)
        if start >= end:
            raise ValueError('Bounds out of order')
    except (ValueError, OverflowError):
        parser.error('--since and --until must be increasing timestamps with explicit offsets and whole seconds')

    def saved_receipts():
        for index, path in enumerate(args.receipts, start=1):
            try:
                receipt = json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_keys)
                yield receipt, receipt_span(receipt)
            except (OSError, ValueError, OverflowError, RecursionError):
                parser.error(f'cannot read receipt argument {index} as coverage receipt JSON')

    result = compare(start, end, saved_receipts())
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
