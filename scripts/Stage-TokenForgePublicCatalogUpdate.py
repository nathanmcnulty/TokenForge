"""Build and review one offline catalog candidate from an accepted AppId review run."""

import argparse
from collections import Counter
from contextlib import closing
from copy import deepcopy
from datetime import datetime, timezone
import importlib.util
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

sys.dont_write_bytecode = True
from tokenforge_catalog_candidate import candidate_commit, compact_json, git_write
from tokenforge_offline_catalog import app_id_is_canonical, bound_audience_review


def load_tool(filename):
    spec = importlib.util.spec_from_file_location(filename, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


reviewer = load_tool('Review-TokenForgeAppIdBatch.py')
publisher = load_tool('Publish-TokenForgePublicCatalog.py')


def stamp(value):
    return value.isoformat().replace('+00:00', 'Z')


def parse_time(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00')).astimezone(timezone.utc)


def promote(app_id, previous, receipts, when):
    newest = max(receipts.values(), key=lambda entry: (entry['observedOn'], entry['source']))
    observed = stamp(parse_time(newest['observedOn'] + 'T00:00:00Z'))
    if previous is None:
        record = {'AppId': app_id, 'FirstSeenAt': observed, 'LastSeenAt': observed, 'Records': {
            'Discovery///': {'Kind': 'Discovery', 'TenantFingerprint': None, 'PrincipalFingerprint': None,
                             'ResourceId': None, 'FirstSeenAt': observed, 'LastSeenAt': observed,
                             'CurrentVersionFirstSeenAt': observed, 'PresentInLatestRun': False,
                             'Attributes': {'AppId': app_id, 'SourceClaims': [], 'MetadataConflicts': []},
                             'Sources': [], 'PreviousVersions': []}}}
    else:
        record = deepcopy(previous['CatalogRecord'])
    discovery = record['Records']['Discovery///']
    attrs = discovery['Attributes']
    if previous is not None and attrs.get('Ownership') != 'VerifiedMicrosoftOwner':
        version = {field: discovery[field] for field in ('Attributes', 'Sources', 'ContentSha256', 'LastSeenAt')}
        version['Attributes'] = attrs.copy()
        version['FirstSeenAt'] = discovery['CurrentVersionFirstSeenAt']
        discovery['PreviousVersions'].append(version)
        current = max(when, parse_time(discovery['LastSeenAt']))
        discovery.update(CurrentVersionFirstSeenAt=stamp(current), LastSeenAt=stamp(current))
        record['LastSeenAt'] = stamp(max(current, parse_time(record['LastSeenAt'])))
    if attrs.get('Ownership') != 'VerifiedMicrosoftOwner':
        attrs['Ownership'] = 'VerifiedMicrosoftOwner'
        discovery['ContentSha256'] = reviewer.digest(compact_json({
            'Attributes': attrs, 'Sources': discovery['Sources']}))
    evidence = {'EvidenceSource': newest['source'], 'ObservedAtUtc': newest['observedOn'],
                'Result': 'MicrosoftOwner', 'GraphErrorCode': None,
                'OwnerOutsideTargetTenant': None, 'ServicePrincipalType': None,
                'ReviewedEvidenceIds': sorted(receipts)}
    if previous is not None:
        previous_evidence = previous.get('Evidence') or {}
        if previous_evidence.get('SignInAudience') and previous_evidence.get('AudienceReviewedEvidenceIds'):
            evidence.update(SignInAudience=previous_evidence['SignInAudience'],
                            AudienceReviewedEvidenceIds=previous_evidence['AudienceReviewedEvidenceIds'])
            for key in ('SignInAudienceReview', 'SignInAudienceReviewHistory'):
                if key in previous_evidence:
                    evidence[key] = previous_evidence[key]
    return record, evidence


def preserve_additions(nonverified, promoting):
    """Index all legacy pins before the first promoted row loses its evidence."""
    if 'PublicAdditions' in nonverified:
        return None
    pending = nonverified['Applications']
    if not any((pending[app].get('Evidence') or {}).get('PublicSourceRevision')
               for app in promoting if app in pending):
        return None
    stamp = reviewer.delta.pinned_sources(nonverified)['microsoftApps']
    pins = stamp['additions']
    if pins.keys() & set(promoting):
        reviewer.delta.validate_additions(stamp, reviewer.claim_ledger({}, pending))
        nonverified['PublicAdditions'] = pins
        return pins
    return None


def apply_case(app_id, case, bindings, verified, excluded, ledger, when):
    active = {key: bindings[key] for key in case['activeEvidenceIds']}
    if any(entry['appId'] != app_id for entry in active.values()):
        raise ValueError(f'Review evidence AppId mismatch for {app_id}')
    state = case['reviewState']
    if state not in ('MicrosoftOwner', 'Unresolved'):
        return set(), state
    owners = {key: entry for key, entry in active.items()
              if entry['outcome'] == 'MicrosoftOwner'
              and entry['source'] in reviewer.RECEIPT_SOURCES['MicrosoftOwner']}
    audiences = {key: entry['audience'] for key, entry in active.items()
                 if entry['outcome'] == 'Audience' and entry['source'] == 'DeclaredAudience'}
    if len(set(audiences.values())) > 1:
        return set(), 'Conflicting DeclaredAudience evidence'

    changed = set()
    if state == 'MicrosoftOwner' and owners and app_id not in verified:
        previous = excluded.pop(app_id, None)
        verified[app_id], ledger[app_id] = promote(app_id, previous, owners, when)
        changed.update((0, 2))
        if previous is not None:
            changed.add(1)
    if audiences and (app_id in verified or app_id in excluded):
        audience = next(iter(audiences.values()))
        if app_id in verified:
            evidence = ledger[app_id]
            index = 2
        else:
            evidence = excluded[app_id].get('Evidence') or {}
            index = 1
        audience_ids = sorted(audiences)
        prior = bound_audience_review(app_id, evidence)
        review = dict(AppId=app_id, Value=audience, EvidenceIds=audience_ids,
                      ObservedOn=max(active[key]['observedOn'] for key in audience_ids))
        if prior != review:
            if prior:
                evidence.setdefault('SignInAudienceReviewHistory', []).append(
                    {'Value': evidence['SignInAudience'], 'Review': prior})
            evidence.update(SignInAudience=audience, AudienceReviewedEvidenceIds=audience_ids,
                            SignInAudienceReview=review)
            if index == 1:
                excluded[app_id]['Evidence'] = evidence
            changed.add(index)
    if changed:
        return changed, None
    if app_id in verified or (audiences and app_id in excluded):
        return changed, 'Already matches eligible reviewed findings'
    if any(entry['outcome'] == 'Inconclusive' for entry in active.values()):
        return changed, 'Inconclusive ownership evidence'
    if audiences:
        return changed, 'DeclaredAudience requires an existing entry or eligible promotion'
    return changed, f'{state}: no accepted MicrosoftOwner or applicable DeclaredAudience evidence'


def stage(args):
    with closing(sqlite3.connect(args.state.resolve().as_uri() + '?mode=ro', uri=True)) as connection:
        report = reviewer.load_report(connection, args.run)
    if report is None:
        raise ValueError('Review report is unavailable')
    if report['format'] != 'TokenForgeAppIdReviewReport' or report['schemaVersion'] != 1:
        raise ValueError('Unsupported AppId review report')
    if report['catalogCommit'] != args.expected_parent:
        raise ValueError('Review catalogCommit does not match --expected-parent')

    base = publisher.PublicCatalogReview(args.repo, args.expected_parent)
    documents, _ = base.snapshot()
    verified, excluded, ledger = [doc['Applications'] for doc in documents]
    dispositions_before = Counter(row['Disposition'] for row in excluded.values())
    cases = report['cases']
    bindings = report['reviewedEvidence']
    assessed = reviewer.assess(cases, bindings, set(), (verified, excluded, ledger, {}), {})
    app_ids = sorted(set(args.app_id or cases))
    when = max(parse_time(report['issueUpdatedAt']),
               datetime.fromtimestamp(int(base._read('show', '-s', '--format=%ct', base.commit)), timezone.utc))
    promoting = {app for app in app_ids if assessed.get(app, {}).get('reviewState') == 'MicrosoftOwner'}
    preserve_additions(documents[1], promoting)
    staged, skipped, changed = [], {}, set()
    for app_id in app_ids:
        if not app_id_is_canonical(app_id):
            raise ValueError(f'Expected a canonical AppId: {app_id}')
        if app_id not in cases:
            raise ValueError(f'{app_id}: no case in the selected review run')
        case = assessed[app_id]
        for field in ('reviewState', 'activeEvidenceIds', 'declaredAudiences'):
            if case[field] != cases[app_id][field]:
                raise ValueError(f'{app_id}: review case disagrees with its active evidence ({field})')
        for key in case['activeEvidenceIds']:
            entry = bindings[key]
            if key != reviewer.digest(reviewer.json_text(entry).encode()):
                raise ValueError(f'{app_id}: invalid reviewed evidence binding ID')
        updates, reason = apply_case(app_id, case, bindings, verified, excluded, ledger, when)
        if updates:
            staged.append(app_id)
            changed.update(updates)
        elif args.app_id and reason != 'Already matches eligible reviewed findings':
            raise ValueError(f'{app_id} is ineligible: {reason}')
        else:
            skipped[app_id] = reason
    if not changed:
        raise ValueError('No semantic catalog changes: ' + '; '.join(
            f'{app_id}: {reason}' for app_id, reason in skipped.items()))
    candidate = finish_candidate(base, documents, changed, dispositions_before, when, args.commit_message)
    receipt = publisher.review(args.repo, args.expected_parent, candidate)
    return {'expectedParent': args.expected_parent, 'candidate': candidate,
            'reviewSha256': reviewer.digest(receipt), 'stagedAppIds': staged, 'skipped': skipped}


def finish_candidate(base, documents, changed, dispositions_before, when, message):
    verified, excluded, _ = [doc['Applications'] for doc in documents]
    summary = documents[1].get('Summary')
    if summary is not None and 0 in changed:
        after = Counter(row['Disposition'] for row in excluded.values())
        counts = {'verifiedIds': len(verified), 'totalIds': len(verified) + len(excluded)}
        counts.update({key: after[key] for key in dispositions_before.keys() | after.keys()})
        if any(summary.get(key) != value for key, value in counts.items()):
            summary.update(counts)
            changed.add(1)
    for index in changed:
        doc = documents[index]
        if 'UpdatedAt' in doc and parse_time(doc['UpdatedAt']) < when:
            doc['UpdatedAt'] = stamp(when)

    return candidate_commit(base, documents, changed, when, message)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--run', type=int, help='Review run number (default: latest)')
    parser.add_argument('--repo', default='.')
    parser.add_argument('--expected-parent', required=True)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument('--app-id', action='append', type=str.lower)
    selection.add_argument('--all-eligible', action='store_true')
    parser.add_argument('--commit-message', default='Stage reviewed TokenForge catalog updates')
    parser.add_argument('--output-review', type=Path, help='Write the staging summary to a new file')
    args = parser.parse_args()
    try:
        result = publisher.canonical_json(stage(args))
        if args.output_review:
            with args.output_review.open('xb') as output:
                output.write(result)
        else:
            sys.stdout.buffer.write(result)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, sqlite3.Error,
            subprocess.SubprocessError) as exc:
        parser.exit(2, f'Staging failed: {exc}\n')


if __name__ == '__main__':
    main()
