"""Summarize retained catalog evidence and collect its observation history."""

from collections import Counter

from tokenforge_lib.catalog_quality import (
    CLAIM_FIELDS, discovery_history, EVIDENCE_FIELDS, evidence_history, freshness, load_quality_snapshot,
    observation, revision_counts, source_counts,
)


def partition_summary(rows, evidence, history, ref, locations, as_of, days):
    fields = Counter(dict.fromkeys(CLAIM_FIELDS + EVIDENCE_FIELDS, 0))
    ages = {name: Counter(dict.fromkeys(('Fresh', 'Stale', 'Future', 'Unknown'), 0))
            for name in ('discovery', 'evidence', 'audienceReview')}
    previous = with_claims = with_evidence = 0
    for app, row in rows.items():
        if history.claims is not None:
            history.partitions[ref, app] = 'Verified' if evidence is not None else 'NonVerified'
        record = (row if evidence is not None else row['CatalogRecord'])['Records']['Discovery///']
        obs = evidence[app] if evidence is not None else row.get('Evidence') or {}
        seen, claims, versions = discovery_history(history, app, record, ref, locations)
        observed, reviewed, facts = evidence_history(history, app, obs, ref)
        fields.update(claims | facts)
        previous += versions
        with_claims += bool(record['Attributes'].get('SourceClaims'))
        with_evidence += bool(obs)
        for key, when in (('discovery', seen), ('evidence', observed), ('audienceReview', reviewed)):
            ages[key][freshness(when, as_of, days)] += 1
    return {'applications': len(rows), 'previousDiscoveryVersions': previous,
            'withSourceClaims': with_claims, 'withEvidence': with_evidence,
            'withExplicitField': fields, 'freshness': ages}


def snapshot(repo, commit, history, as_of, days):
    documents, hashes, ledger, stamps = load_quality_snapshot(repo, commit)
    verified, excluded, evidence = (doc['Applications'] for doc in documents)
    baseline = documents[1]
    additions = stamps['microsoftApps']['additions']
    locations = {stamp['url']: name for name, stamp in stamps.items()}
    if len(locations) != len(stamps) or not all(isinstance(url, str) and url for url in locations):
        raise ValueError('Invalid source locations')

    revisions = revision_counts(ledger)
    sources = {}
    for name, stamp in stamps.items():
        expected, count = source_counts(stamp, ledger)
        checked = observation(stamp.get('checkedAt'))
        sources[name] = {'revision': stamp['revision'], 'sha256': stamp['sha256'],
                         'checkedAt': checked, 'freshness': freshness(checked, as_of, days),
                         'publishedBaselineIds': expected, 'retainedBaselineIds': count,
                         'countsMatch': count == expected if expected is not None else None}

        if name in revisions:
            sources[name]['claimUrlIdsByRevision'] = revisions[name]

    indexed = 'PublicAdditions' in baseline
    pins = [{'appId': app, 'admissionPartition': 'NonVerified', 'admissionDisposition': 'Pending',
             'currentPartition': 'Verified' if app in verified else 'NonVerified',
             **{key: pin[key] for key in ('baseSha256', 'revision', 'sha256', 'claimsSha256')}}
            for app, pin in sorted(additions.items())]
    return {
        'commit': commit, 'sha256': hashes, 'sources': sources,
        'publicAdditions': {'source': 'microsoftApps', 'indexPresent': indexed,
                            'recoveredFromEvidence': 0 if indexed else len(pins),
                            'superseded': len(baseline['PublicAdditions']) - len(pins) if indexed else 0,
                            'active': pins},
        'partitions': {
            'Verified': partition_summary(verified, evidence, history, commit, locations, as_of, days),
            'NonVerified': partition_summary(excluded, None, history, commit, locations, as_of, days),
        },
    }
