#!/usr/bin/env python3
"""Gate two pinned public catalog snapshots locally, without Git transport."""

import argparse
from collections import Counter
from dataclasses import dataclass, field
from datetime import date
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
import subprocess
import sys
from urllib.parse import urlsplit

from tokenforge_offline_catalog import claim_ledger, unique

quality = import_module('Report-TokenForgeCatalogEvidenceQuality')
delta = quality.delta
publisher = quality.publisher
SOURCES = import_module('Invoke-TokenForgePublicCatalogIngestion').SOURCES
LOCATIONS = {f'https://raw.githubusercontent.com/{repo}/{branch}/{path}': name
             for name, (repo, branch, path) in SOURCES.items()}
AUDIENCE_PINS = {'SourceSha256', 'ClaimSha256', 'CaseEvidenceSha256', 'AcceptanceSha256'}
FORMAT = 'TokenForgeCatalogQuality'
VERSION = 1


def digest(value):
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
    return sha256(raw.encode()).hexdigest()


def nonblank(value):
    if value is None:
        return False
    if not isinstance(value, str):
        raise ValueError('Expected text')
    return bool(value.strip())


def public_url(value):
    if not nonblank(value):
        return False
    parsed = urlsplit(value)
    # urlsplit validates numeric syntax and range only when the port is read.
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None
            or parsed.netloc.endswith(':') or parsed.port == 0 or any(c.isspace() for c in value)):
        raise ValueError('Invalid public source URL')
    return True


@dataclass
class Subject:
    binding: str = ''
    coverage: set = field(default_factory=set)
    dates: dict = field(default_factory=dict)
    gaps: dict = field(default_factory=dict)
    events: dict = field(default_factory=dict)

    def gap(self, code, name, facts):
        # Classification compares only the evidence for this issue. Approval
        # additionally requires the complete subject binding to match.
        self.gaps[code, name] = digest(facts)

    def observe(self, channel, when, facts):
        self.dates[channel] = when
        if when is None:
            self.gap('MissingDate', channel, facts)


def claim_pin(claim, app, stamps):
    source = LOCATIONS.get(claim.get('Location'))
    if source:
        pin = delta.claim_pin(stamps[source], app)
        return pin['revision'], pin['sha256']


def conflict_facts(app, name, when, discovery, evidence, stamps):
    # The report collapses unconfigured sources into "Other". Recover the
    # precise attribution for each variant, including same-time history.
    origins = []
    if name in quality.CLAIM_FIELDS:
        previous = discovery.get('PreviousVersions', []) if when else []
        for payload in [discovery, *previous]:
            if quality.observation(payload.get('LastSeenAt')) != when:
                continue
            for claim in payload['Attributes'].get('SourceClaims') or []:
                value = quality.fact(name, claim.get(name), app)
                if value is not None:
                    origins.append(digest([payload is discovery, value, claim.get('Location'),
                                           claim.get('SourceName'), claim.get('Evidence'),
                                           claim_pin(claim, app, stamps)]))
    else:
        # Only audience reviews have a history among the evidence fields.
        current = dict(evidence['SignInAudienceReview'], ObservedOn=when)
        origins.append(digest([True, evidence[name], current, evidence.get('SourceUrl')]))
        for entry in evidence.get('SignInAudienceReviewHistory', []):
            if quality.observation(entry['Review']['ObservedOn']) == when:
                origins.append(digest([False, entry['Value'], dict(entry['Review'], ObservedOn=when)]))
    return when, sorted(origins)


def check_evidence(evidence, admission):
    for key in ('ReviewedEvidenceIds', 'AudienceReviewedEvidenceIds'):
        if key in evidence:
            ids = evidence[key]
            if (not isinstance(ids, list) or not ids or not all(delta.hex_id(i, 64) for i in ids)
                    or len(set(ids)) != len(ids)):
                raise ValueError('Invalid receipt IDs')
    if evidence.get('AudienceReviewedEvidenceIds') and not evidence.get('SignInAudience'):
        raise ValueError('Audience receipts without value')
    if 'PublicSourceRevision' in evidence or 'PublicCaptureSha256' in evidence:
        if (evidence['PublicSourceRevision'] != admission['revision']
                or evidence['PublicCaptureSha256'] != admission['sha256']):
            raise ValueError('Inconsistent admission evidence')
    reviews = []
    for entry in evidence.get('SignInAudienceReviewHistory', []):
        if entry['Value'] not in quality.AUDIENCES:
            raise ValueError('Invalid past audience')
        reviews.append(entry['Review'])
    if evidence.get('SignInAudienceReview') is not None:
        reviews.append(evidence['SignInAudienceReview'])
    for review in reviews:
        if quality.observation(review['ObservedOn']) is None:
            raise ValueError('Undated review')
        for key in AUDIENCE_PINS:
            if key in review and not delta.hex_id(review[key], 64):
                raise ValueError('Invalid review pin')


def application(app, record, evidence, verified, stamps, admissions):
    discovery = record['Records']['Discovery///']
    if discovery['Kind'] != 'Discovery':
        raise ValueError('Invalid discovery')
    # Reconciliation supersedes the admission for counting, but the original
    # pending evidence can still cite the archived capture.
    check_evidence(evidence, admissions.get(app, stamps['microsoftApps']))
    history = quality.History()
    seen, fields, _ = quality.discovery_history(history, app, discovery, 'snapshot', LOCATIONS)
    observed, reviewed, facts = quality.evidence_history(history, app, evidence, 'snapshot')
    claims = discovery['Attributes'].get('SourceClaims') or []
    # Bind exceptions to actual bytes of the normalized row and its effective
    # source pins. Stored content hashes and opaque variant numbers can survive edits.
    pins = {}
    subject = Subject()
    if verified:
        subject.coverage.add('Verified')
    subject.coverage.update(fields | facts)
    missing_origins = []
    if not claims:
        unsupported = [discovery['Attributes'].get(name) for name in quality.CLAIM_FIELDS]
        subject.gap('MissingProvenance', 'SourceClaims', [seen, unsupported, discovery.get('Sources')])
    else:
        subject.coverage.add('SourceClaims')
    for claim in claims:
        location = claim.get('Location')
        origin = (public_url(location), nonblank(claim.get('SourceName')), nonblank(claim.get('Evidence')))
        if not all(origin):
            missing_origins.append(digest([claim, claim_pin(claim, app, stamps)]))
        source = LOCATIONS.get(location)
        if source:
            pins[source] = claim_pin(claim, app, stamps)
            subject.coverage.add(source)
            for name in quality.CLAIM_FIELDS:
                if quality.fact(name, claim.get(name), app) is not None:
                    subject.coverage.add(source + '.' + name)
    claim_facts = sorted(map(digest, claims)) if seen is None or not fields else []
    subject.observe('discovery', seen, [claim_facts, pins])
    if claims and not fields:
        subject.gap('MissingProvenance', 'ClaimFacts', [seen, claim_facts, pins])
    if missing_origins:
        subject.gap('MissingProvenance', 'ClaimOrigin', [seen, sorted(missing_origins)])
    if evidence:
        subject.coverage.add('Evidence')
        primary = {k: v for k, v in evidence.items() if not k.startswith(('SignInAudience', 'AudienceReviewed'))}
        subject.observe('evidence', observed, primary)
        if not nonblank(evidence.get('EvidenceSource')):
            subject.gap('MissingProvenance', 'EvidenceSource', primary)
        if public_url(evidence.get('SourceUrl')):
            subject.coverage.add('SourceUrl')
        subject.coverage.update(evidence.keys() & {'ReviewedEvidenceIds', 'AudienceReviewedEvidenceIds'})
    else:
        subject.gap('MissingProvenance', 'Evidence', verified)
    if 'SignInAudience' in facts:
        audience = [evidence['SignInAudience'], evidence.get('AudienceReviewedEvidenceIds'),
                    evidence.get('SourceUrl'), evidence.get('EvidenceSource')]
        subject.observe('audienceReview', reviewed, audience)
        # A receipt replacement can leave the previous review on the row.
        # Only a review bound to this value supplies current pin coverage.
        review = evidence['SignInAudienceReview'] if reviewed else {}
        present = AUDIENCE_PINS & review.keys()
        subject.coverage.update('SignInAudienceReview.' + key for key in present)
        other_sources = subject.coverage & {'AudienceReviewedEvidenceIds', 'SourceUrl'}
        if present != AUDIENCE_PINS and not other_sources:
            subject.gap('MissingProvenance', 'SignInAudience', [audience, dict(review, ObservedOn=reviewed)])

    # Dated observations may also compete across versions or pins. Undated
    # payloads compete only internally, exactly as in the evidence report.
    for (_, name), groups in history.facts.items():
        for (when, _), variants in groups.items():
            if when:
                subject.events[name, when] = set(variants)
            current = any(version in ('snapshot/current', 'snapshot/evidence', 'snapshot/audience')
                          for origins in variants.values() for version, _ in origins)
            if current and len(variants) > 1:
                conflict = conflict_facts(app, name, when or None, discovery, evidence, stamps)
                subject.gap('Contradiction', name, conflict)
    subject.binding = digest([verified, record, evidence, pins])
    return subject


def snapshot(repo, commit, as_of, days):
    documents, hashes = publisher.PublicCatalogReview(repo, commit).snapshot()
    verified, excluded, evidence = (doc['Applications'] for doc in documents)
    ledger = claim_ledger(verified, excluded)
    if not ledger:
        raise ValueError('Empty catalog')
    stamps = delta.pinned_sources(documents[1])
    delta.validate_additions(stamps['microsoftApps'], ledger)
    subjects = {}
    counts = {}
    for name, stamp in stamps.items():
        if LOCATIONS.get(stamp['url']) != name:
            raise ValueError('Invalid upstream location')
        subject = subjects[name] = Subject(digest(stamp))
        capture = (stamp['revision'], stamp['sha256'])
        subject.observe('checkedAt', quality.observation(stamp.get('checkedAt')), capture)
        expected = stamp.get('currentIdCount')
        if expected is not None and (type(expected) is not int or expected < 0):
            raise ValueError('Invalid upstream count')
        retained = sum(app not in stamp['additions'] and any(c.get('Location') == stamp['url']
                       for c in claims or []) for app, claims in ledger.items())
        counts[name] = {'published': expected, 'retained': retained}
        if expected is None:
            subject.gap('MissingProvenance', 'currentIdCount', capture)
        elif expected != retained:
            subject.gap('CountMismatch', 'currentIdCount', [expected, retained])

    admissions = documents[1].get('PublicAdditions', stamps['microsoftApps']['additions'])
    for app, row in verified.items():
        subjects[app] = application(app, row, evidence[app], True, stamps, admissions)
    for app, row in excluded.items():
        subjects[app] = application(app, row['CatalogRecord'], row.get('Evidence') or {}, False, stamps, admissions)

    coverage, gaps, ages = Counter(), Counter(), Counter()
    for subject in subjects.values():
        coverage.update(subject.coverage)
        gaps.update(code for code, _ in subject.gaps)
        ages.update(channel + '.' + quality.freshness(when, as_of, days)
                    for channel, when in subject.dates.items())
    summary = {'commit': commit, 'sha256': hashes, 'applications': len(ledger), 'coverage': coverage,
               'freshness': ages, 'issues': gaps, 'sourceCounts': counts}
    return subjects, summary, stamps


def exceptions(path, policy):
    if path is None:
        return {}, None
    raw = path.read_bytes()
    document = json.loads(raw.decode(), object_pairs_hook=unique, parse_constant=publisher.reject_json_constant)
    entries = document.pop('exceptions')
    if (digest(document) != digest(dict(policy, format=FORMAT + 'Exceptions'))
            or not isinstance(entries, list)):
        raise ValueError('Invalid review header')
    approvals = {}
    for entry in entries:
        if entry.keys() != {'issueSha256', 'expiresOn', 'justification'}:
            raise ValueError('Invalid review fields')
        issue, expiry = entry['issueSha256'], entry['expiresOn']
        if (not delta.hex_id(issue, 64) or issue in approvals or not nonblank(entry['justification'])
                or date.fromisoformat(expiry).isoformat() != expiry or expiry < policy['asOf'][:10]):
            raise ValueError('Invalid or expired review')
        entry['justification'].encode()
        approvals[issue] = expiry
    return approvals, sha256(raw).hexdigest()


def compare(before, after, old_stamps, new_stamps, policy, approvals):
    findings, reviewed = [], []
    as_of, days = policy['asOf'], policy['maxAgeDays']
    old_stamp, new_stamp = old_stamps['microsoftApps'], new_stamps['microsoftApps']
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        identity = {'source' if key in SOURCES else 'appId': key}

        def block(code, name, inherited=False, **details):
            findings.append(dict(identity, code=code, field=name, inherited=inherited, **details))

        if new is None:
            block('Removed', 'Application')
            continue
        if key in SOURCES and old_stamps[key]['revision'] == new_stamps[key]['revision']:
            if old_stamps[key]['sha256'] != new_stamps[key]['sha256']:
                block('CaptureChanged', 'sha256')
        if key in old_stamp['additions'] and old_stamp['sha256'] == new_stamp['sha256']:
            if old_stamp['additions'][key] != new_stamp['additions'].get(key):
                block('AdmissionChanged', 'microsoftApps')
        if old:
            for name in sorted(old.coverage - new.coverage):
                block('CoverageLost', name)
            for event, values in sorted(new.events.items()):
                prior = old.events.get(event)
                name, when = event
                channel = 'audienceReview' if name == 'SignInAudience' else 'discovery'
                current_conflict = ('Contradiction', name) in new.gaps and new.dates[channel] == when
                if prior and values - prior and not current_conflict:
                    block('SameTimeChange', name, observedAt=when)
        for channel, when in sorted(new.dates.items()):
            previous = old.dates.get(channel) if old else None
            status = quality.freshness(when, as_of, days)
            if status == 'Future':
                block('Future', channel, observedAt=when)
            elif when and previous and when < previous and previous <= as_of:
                block('Older', channel, before=previous, observedAt=when)
            elif status == 'Stale' and (not previous or previous > as_of):
                block('NewStale', channel, observedAt=when)
        for (code, name), facts in sorted(new.gaps.items()):
            if not old or code == 'CountMismatch' or old.gaps.get((code, name)) != facts:
                block(code, name)
            elif old.binding != new.binding:
                block(code, name, inherited=True)
            else:
                issue = digest([policy, identity, code, name, new.binding])
                if issue in approvals:
                    reviewed.append(dict(identity, code=code, field=name, issueSha256=issue,
                                         expiresOn=approvals.pop(issue)))
                else:
                    block(code, name, inherited=True, issueSha256=issue)
    if approvals:
        raise ValueError('Unmatched reviews')
    return findings, reviewed


def evaluate(repo, baseline, candidate, as_of, max_age_days=30, exceptions_path=None):
    """Return the strict offline report. Invalid input raises without a decision."""
    as_of = quality.observation(as_of)
    if len(as_of) == 10:
        as_of += 'T23:59:59.9999999Z'
    if max_age_days < 0:
        raise ValueError('Invalid policy')
    policy = {'schemaVersion': VERSION, 'baseline': baseline, 'candidate': candidate, 'asOf': as_of,
              'maxAgeDays': max_age_days}
    approvals, pin = exceptions(exceptions_path, policy)
    before, baseline_summary, old_stamps = snapshot(repo, baseline, as_of, max_age_days)
    after, candidate_summary, new_stamps = snapshot(repo, candidate, as_of, max_age_days)
    findings, reviewed = compare(before, after, old_stamps, new_stamps, policy, approvals)
    blocking = Counter(f['code'] for f in findings if not f['inherited'])
    report = {'format': FORMAT, **policy, 'exceptionsSha256': pin,
              'snapshots': [baseline_summary, candidate_summary], 'passed': not findings,
              'noNewBlockers': not blocking, 'blocking': blocking,
              'needsReview': Counter(f['code'] for f in findings if f['inherited']),
              'findings': findings, 'reviewed': reviewed}
    return report


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, 'error: invalid arguments, see --help\n')


def main():
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--catalog-repo', required=True, type=Path)
    parser.add_argument('--baseline', required=True, help='Full local baseline commit ID')
    parser.add_argument('--candidate', required=True, help='Full local candidate commit ID')
    parser.add_argument('--as-of', required=True, help='Inclusive UTC date or UTC instant')
    parser.add_argument('--max-age-days', type=int, default=30)
    parser.add_argument('--exceptions', type=Path, help='Reviewed historical issues JSON')
    flags = [arg.partition('=')[0] for arg in sys.argv[1:] if arg.startswith('--')]
    if len(set(flags)) != len(flags):
        parser.error('Duplicate option')
    args = parser.parse_args()
    try:
        report = evaluate(args.catalog_repo, args.baseline, args.candidate, args.as_of,
                          args.max_age_days, args.exceptions)
        print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))
        return int(not report['passed'])
    except (ValueError, KeyError, AttributeError, TypeError, OSError, RecursionError, subprocess.TimeoutExpired):
        parser.exit(2, 'error: invalid policy, exceptions or local public catalog\n')


if __name__ == '__main__':
    raise SystemExit(main())
