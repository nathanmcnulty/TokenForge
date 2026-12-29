"""Shared bounds, schemas and validation for local sign-in reports."""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
import re
import stat

from tokenforge_entra_csv import (EXPORT_KINDS, EXPORT_STATES, PORTAL_ROW_CAP, incomplete_reasons,
                                 instant, resource_match)
from tokenforge_offline_catalog import app_id_is_canonical, unique


COMMON = {'AppId', 'ResourceIdentity', 'ResourceServicePrincipalId'}
TABLE_FIELDS = {
    'SigninLogs': COMMON | {'ResourceId'},
    'AADNonInteractiveUserSignInLogs': COMMON,
    'AADServicePrincipalSignInLogs': COMMON,
    'AADManagedIdentitySignInLogs': COMMON,
}

REPORT_FORMAT = 'TokenForgeEntraSignInCsvGapReport'
REPORT_FIELDS = {'Format', 'SchemaVersion', 'CatalogCommit', 'Since', 'UntilExclusive', 'ExportKind',
                 'OperatorReportedExportStatus', 'DocumentedRowCap', 'Counts', 'IncompleteReasons',
                 'SourceWindowCoverage', 'TenantHistoryComplete', 'ActualAudience', 'SignInOutcome',
                 'Candidates', 'ObservedResources'}
COUNT_FIELDS = {'CsvRows', 'RowsInWindow', 'UpperBoundaryRowsSkipped', 'RowsOutsideWindow',
                'MalformedDates', 'UnusableApplicationIds', 'UnusableResourceIds'}
NO_FILE_STATES = ('Incomplete', 'Unavailable')
# At the portal row cap, the producer emits up to 100,000 candidates and
# 100,000 resources, whose indented entries together fit within 29 MB.
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_BATCH_BYTES = 64 * 1024 * 1024
MAX_REPORTS = 128


@dataclass(frozen=True)
class Receipt:
    category: str
    since: str
    until: str
    status: str
    totals: dict[str, int]
    incomplete_reasons: list[str]
    apps: dict[str, int]
    resources: dict[str, int]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(value, names):
    require(isinstance(value, dict) and value.keys() == names, 'Unexpected aggregate fields')


def invalid_number(_):
    raise ValueError('Invalid JSON number')


def read_local(path, byte_limit):
    require(stat.S_ISREG(path.lstat().st_mode), 'Expected a regular file')
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), 'Expected a regular file')
        raw = stream.read(byte_limit + 1)
    require(len(raw) <= byte_limit, 'Input exceeds byte limit')
    return raw, json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_number)


def utc_instant(value):
    require(isinstance(value, str) and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', value),
            'Use whole-second UTC bounds')
    datetime.fromisoformat(value[:-1] + '+00:00')
    return value


def window(value, since, until):
    kind = value['ExportKind']
    low, high = [instant(value[key], require_zone=True) for key in ('Since', 'UntilExclusive')]
    require(kind in EXPORT_KINDS and since <= low < high <= until, 'Category or validation envelope mismatch')
    return kind, low, high


def identifier_counts(rows, verified, nonverified, resource):
    require(isinstance(rows, list), 'Expected a list of identifier counts')
    result = {}
    for row in rows:
        if resource:
            fields(row, {'SourceColumn', 'Identifier', 'CsvRows', 'ExactCatalogAppIdMatch'})
            key = row['Identifier']
            require(app_id_is_canonical(key) and row['SourceColumn'] == 'Resource ID' and
                    row['ExactCatalogAppIdMatch'] == resource_match(key, verified, nonverified), 'Invalid resource entry')
        else:
            fields(row, {'AppId', 'Disposition', 'CsvRows'})
            key = row['AppId']
            require(app_id_is_canonical(key) and key not in verified and key not in nonverified and
                    row['Disposition'] == 'Pending', 'Invalid application candidate')
        count = row['CsvRows']
        require(key not in result and type(count) is int and 0 < count <= PORTAL_ROW_CAP, 'Invalid identifier count')
        result[key] = count
    return result


def validate(report, commit, verified, nonverified, since, until):
    fields(report, REPORT_FIELDS)
    status = report['OperatorReportedExportStatus']
    require(report['Format'] == REPORT_FORMAT and type(report['SchemaVersion']) is int and report['SchemaVersion'] == 1 and
            report['CatalogCommit'] == commit and type(report['DocumentedRowCap']) is int and
            report['DocumentedRowCap'] == PORTAL_ROW_CAP and
            status in EXPORT_STATES and report['SourceWindowCoverage'] == 'Unknown' and
            report['TenantHistoryComplete'] is False and report['ActualAudience'] == 'UnknownFromEntraSignInExport' and
            report['SignInOutcome'] == 'NotEvaluated', 'Unrecognized CSV receipt provenance or coverage')
    kind, low, high = window(report, since, until)
    totals = report['Counts']
    fields(totals, COUNT_FIELDS)
    require(all(type(n) is int and 0 <= n <= PORTAL_ROW_CAP for n in totals.values()), 'Invalid row counts')
    in_window = totals['RowsInWindow']
    require(totals['CsvRows'] == in_window + totals['UpperBoundaryRowsSkipped'] + totals['RowsOutsideWindow'] +
            totals['MalformedDates'] and totals['UnusableApplicationIds'] <= in_window and
            totals['UnusableResourceIds'] <= in_window and report['IncompleteReasons'] == incomplete_reasons(totals, status),
            'Inconsistent counts or completeness flags')
    apps = identifier_counts(report['Candidates'], verified, nonverified, resource=False)
    resources = identifier_counts(report['ObservedResources'], verified, nonverified, resource=True)
    require(sum(apps.values()) <= in_window - totals['UnusableApplicationIds'] and
            sum(resources.values()) == in_window - totals['UnusableResourceIds'], 'Inconsistent identifier totals')
    # Only fully validated, aggregate fields participate in identity. JSON layout does not change duplicate detection.
    normalized = {**report, 'Since': low, 'UntilExclusive': high,
                  'Candidates': sorted(report['Candidates'], key=lambda row: row['AppId']),
                  'ObservedResources': sorted(report['ObservedResources'], key=lambda row: row['Identifier'])}
    identity = hashlib.sha256(json.dumps(normalized, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return identity, Receipt(kind, low, high, status, totals, report['IncompleteReasons'], apps, resources)


def no_file_receipts(path, since, until):
    if path is None:
        return Counter()
    _, entries = read_local(path, 2 * 1024 * 1024)
    require(isinstance(entries, list) and len(entries) <= 4096, 'Invalid no-file receipt list')
    result = Counter()
    for entry in entries:
        fields(entry, {'ExportKind', 'Since', 'UntilExclusive', 'State'})
        require(entry['State'] in NO_FILE_STATES, 'Only incomplete or unavailable no-file states are accepted')
        result[(*window(entry, since, until), entry['State'])] += 1
    return result
