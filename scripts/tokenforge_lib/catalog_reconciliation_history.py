"""Compare candidate and retained application history without changing either ledger."""

from collections import Counter


def classification(record):
    claims = record['Attributes'].get('SourceClaims', [])
    evidence = {c['Evidence'] for c in claims}
    identity = {c['Location'] for c in claims if c['Evidence'] in
                {'PublishedGraph', 'PublishedMetadata', 'PublishedGitHub'}}
    if len(identity) >= 2:
        return ('CorroboratedPublicIdentityWithDisagreements' if record['Attributes'].get('MetadataConflicts')
                else 'CorroboratedPublicIdentity')
    if identity:
        return 'SinglePublicIdentityClaim'
    if evidence == {'PublishedEntraDocs'}:
        return 'DocumentationOnlyCandidate'
    if evidence == {'PublishedResource'}:
        return 'ResourceOnlyCandidate'
    return 'UnresolvedMixedCandidate'


def compare_applications(old, new, observed, overlap):
    """Check historical retention and collect the application-level review rows."""
    if set(old) - set(new):
        raise ValueError('Historical application loss is prohibited.')
    overlaps = {m['Id']: m['Definitions'] for m in overlap['Matches']}
    added, changes, reobserved, disagreements, unresolved = [], [], [], [], []
    counts = Counter()
    for app_id, app in sorted(new.items()):
        record = app['Records']['Discovery///']
        kind = classification(record)
        counts[kind] += 1
        row = {'id': app_id, 'name': record['Attributes']['Name'], 'classification': kind,
               'permissionIdOverlap': overlaps.get(app_id, []), 'lastObservedAt': record['LastSeenAt']}
        if kind != 'CorroboratedPublicIdentity' or app_id in overlaps:
            unresolved.append(row)
        if record['Attributes'].get('MetadataConflicts'):
            disagreements.append({'id': app_id, 'conflicts': record['Attributes']['MetadataConflicts']})
        if app_id not in old:
            added.append(row)
            continue
        prior = old[app_id]['Records']['Discovery///']
        fields = sorted(k for k in set(prior['Attributes']) | set(record['Attributes'])
                        if prior['Attributes'].get(k) != record['Attributes'].get(k))
        if prior['Sources'] != record['Sources']:
            fields.append('Sources')
        if fields:
            changes.append({'id': app_id, 'fields': fields, 'before': prior['Attributes'],
                            'after': record['Attributes'], 'beforeSources': prior['Sources'],
                            'afterSources': record['Sources']})
        elif app_id in observed:
            reobserved.append(app_id)
        if app_id not in observed and app != old[app_id]:
            raise ValueError('Missing observation changed a retained historical record.')
        if app['FirstSeenAt'] != old[app_id]['FirstSeenAt']:
            raise ValueError('Historical first-seen date changed.')
        versions = record['PreviousVersions']
        for version in prior['PreviousVersions']:
            if version not in versions:
                raise ValueError('Historical observation/version lost.')
        if fields and not any(v['Attributes'] == prior['Attributes'] and v['FirstSeenAt'] == prior['CurrentVersionFirstSeenAt']
                              and v['LastSeenAt'] == prior['LastSeenAt'] for v in versions):
            raise ValueError('Replaced current payload was not retained with original dates.')
    return counts, added, changes, reobserved, disagreements, unresolved
