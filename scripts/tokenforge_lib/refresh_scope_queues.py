"""Build scope gap and token freshness queues from pinned review rounds."""

from collections import Counter, defaultdict

from tokenforge_offline_catalog import utc_timestamp
from tokenforge_lib.refresh_coverage import KINDS, coverage_from_round, scope_support
from tokenforge_lib.refresh_rounds import pinned_round, require_adjacent
from tokenforge_lib.review_files import ReviewInputError, SHA256, plain_date
from tokenforge_lib.review_rounds import AuditVerifier

TOKEN_ONLY_FILTER = 'tokenOnly'


def scope_gaps(old, new, baseline_pin, current_pin, limit, source):
    def partition(coverage):
        pairs = {pair: scope_support(sources) for pair, sources in coverage.pairs.items()}
        counts = Counter(kinds for scopes in pairs.values() for kinds in scopes.values())
        return pairs, {
            'catalogCommit': coverage.receipt['catalogCommit'],
            'verifiedApps': coverage.stats['verifiedApps'],
            'appsWithoutAnyPairEvidence': coverage.stats['appsWithoutAnyPairEvidence'],
            'pairsWithAnyEvidence': len(pairs),
            'pairsWithoutNamedScopes': sum(not scopes for scopes in pairs.values()),
            'pairScopeCountsBySourceCombination': [
                {'sources': list(kinds), 'count': count} for kinds, count in sorted(counts.items())],
            'sourceCoverage': coverage.stats['bySource'],
            'directoryGrantInputSupplied': coverage.stats['directoryGrantInputSupplied'],
        }

    before, baseline = partition(old)
    after, current = partition(new)
    transitions = Counter()
    queue = []
    for app, resource in sorted(before.keys() | after.keys()):
        pair = app, resource
        previous, observed = before.get(pair, {}), after.get(pair, {})
        for scope in previous.keys() | observed.keys():
            a, b = previous.get(scope, ()), observed.get(scope, ())
            if a != b:
                transitions[a, b] += 1
        single_source = {kind: sorted(scope for scope, kinds in observed.items() if kinds == (kind,))
                         for kind in KINDS}
        count = sum(map(len, single_source.values()))
        if count:
            newly_single_source = sum(previous.get(scope) != (kind,)
                                      for kind, scopes in single_source.items() for scope in scopes)
            queue.append({'appId': app, 'resourceId': resource, 'singleSourceScopeCount': count,
                          'newSingleSourceScopeCount': newly_single_source, 'singleSourceScopes': single_source,
                          'scopeEvidence': new.pairs[pair]})
    queue.sort(key=lambda row: (-(len(row['singleSourceScopes'][source]) if source else row['singleSourceScopeCount']),
                               -row['newSingleSourceScopeCount'], row['appId'], row['resourceId']))
    matching = [row for row in queue if source is None or row['singleSourceScopes'][source]]
    return {
        'format': 'TokenForgeCatalogScopeGaps', 'schemaVersion': 1,
        'baseline': {'bundleSha256': baseline_pin, **baseline},
        'current': {'bundleSha256': current_pin, **current},
        'scopeSupportChanges': [{'before': list(a), 'current': list(b), 'count': count}
                                for (a, b), count in sorted(transitions.items())],
        'queueSelection': {'source': source, 'totalPairs': len(queue), 'matchingPairs': len(matching),
                           'limit': limit or None},
        'reviewQueue': matching[:limit] if limit else matching,
        'meaning': 'Counts use exact verified client, resource, and case-sensitive scope tuples. '
                   'Source combinations describe only supplied historical evidence. Missing evidence does not '
                   'establish absence, and overlap does not establish independent corroboration or current access.',
    }


def token_dates(audit, as_of, stale_days):
    dates = defaultdict(dict)
    sources = {entry['path']: entry['sha256'] for entry in audit['scopeSources']}
    cutoff = as_of.isoformat()
    for pair in audit['pairs']:
        for row in pair['tokenScopeObservations']:
            observed = utc_timestamp(row['ObservedAt']) + 'Z'
            location = row['SourcePath']
            if location not in sources or not SHA256.fullmatch(sources[location]):
                raise ReviewInputError('A token observation is missing its pinned scope export')
            future = observed[:10] > cutoff
            roles = ['latestFuture'] if future else ['latestObservation']
            if not future and row['SignatureValidated']:
                roles.append('latestSignatureValidated')
            entry = {'observedAt': observed, 'sourcePath': location, 'sourceSha256': sources[location],
                     'signatureValidated': row['SignatureValidated']}
            order = observed, row['SignatureValidated'], location
            for scope in row['Scopes']:
                scope_dates = dates[pair['AppId'], pair['ResourceId'], scope]
                for role in roles:
                    if role not in scope_dates or order > scope_dates[role][0]:
                        scope_dates[role] = order, entry

    result = {}
    for key, observations in dates.items():
        values = {role: observations[role][1] if role in observations else None
                  for role in ('latestObservation', 'latestSignatureValidated', 'latestFuture')}
        latest = values['latestObservation']
        age = (as_of - plain_date(latest['observedAt'][:10])).days if latest else None
        state = 'futureOnly' if age is None else 'stale' if age >= stale_days else 'recent'
        result[key] = {'status': state, 'ageDays': age, **values}
    return result


def token_freshness(args):
    catalog_pins = {}
    verifier = AuditVerifier()
    baseline_catalog, old_receipt, old_audit, _, _ = pinned_round(
        args.catalog_repo, args.baseline, args.baseline_sha256, catalog_pins, verifier)
    snapshot = pinned_round(
        args.catalog_repo, args.review_bundle, args.review_bundle_sha256, catalog_pins, verifier)
    current_catalog, new_receipt, new_audit, _, plan = snapshot
    require_adjacent(old_receipt, new_receipt, args.baseline_sha256)
    verified = set(baseline_catalog.partition(True)['Applications'])
    current_verified = verified if current_catalog.commit == baseline_catalog.commit else set(
        current_catalog.partition(True)['Applications'])
    if verified != set(old_audit['catalog']['verifiedIds']) or current_verified != set(new_audit['catalog']['verifiedIds']):
        raise ReviewInputError('Verified AppIds differ from the audit denominator')
    as_of = plain_date(plan['asOf'])
    stale_days = args.token_freshness_days if args.token_freshness_days is not None else plan['staleAfterDays']
    before = token_dates(old_audit, as_of, stale_days)
    current = token_dates(new_audit, as_of, stale_days)
    if args.token_freshness_token_only:
        coverage = coverage_from_round(args.review_bundle, snapshot)
        support = {pair: scope_support(sources) for pair, sources in coverage.pairs.items()}

    def totals(receipt, pin, rows):
        return {
            'bundleSha256': pin, 'catalogCommit': receipt['catalogCommit'], 'pairScopes': len(rows),
            'statuses': {status: sum(row['status'] == status for row in rows.values())
                         for status in ('recent', 'stale', 'futureOnly')},
            'pairScopesWithSignatureValidatedObservation': sum(
                row['latestSignatureValidated'] is not None for row in rows.values()),
            'pairScopesWithFutureObservations': sum(row['latestFuture'] is not None for row in rows.values()),
        }

    missing = 'absentFromSuppliedAudit'
    transitions = Counter()
    queue = []
    for app, resource, scope in sorted(before.keys() | current.keys()):
        key = app, resource, scope
        old, new = before.get(key), current.get(key)
        old_state, new_state = (row['status'] if row else missing for row in (old, new))
        if old_state != new_state:
            transitions[old_state, new_state] += 1
        if new is None or new_state != 'recent' or new['latestFuture'] is not None:
            if args.token_freshness_token_only and (
                new is None or support.get((app, resource), {}).get(scope) != ('tokenObservation',)
            ):
                continue
            queue.append({'appId': app, 'resourceId': resource, 'scope': scope, 'baseline': old, 'current': new})
    queue.sort(key=lambda row: (
        0 if row['current'] and row['current']['latestFuture'] else 1 if row['current'] else 2,
        -(row['current']['ageDays'] or 0) if row['current'] else 0, row['appId'], row['resourceId'], row['scope'],
    ))
    limit = args.token_freshness_limit if args.token_freshness_limit is not None else 50
    return {
        'format': 'TokenForgeCatalogTokenFreshness', 'schemaVersion': 1,
        'asOf': as_of.isoformat(), 'staleAfterDays': stale_days,
        'baseline': totals(old_receipt, args.baseline_sha256, before),
        'current': totals(new_receipt, args.review_bundle_sha256, current),
        'statusChanges': [{'baseline': old, 'current': new, 'count': count}
                          for (old, new), count in sorted(transitions.items())],
        'matchingReviewItems': len(queue), 'reviewLimit': limit or None,
        **({'reviewFilter': TOKEN_ONLY_FILTER} if args.token_freshness_token_only else {}),
        'reviewQueue': queue[:limit] if limit else queue,
        'meaning': 'Freshness measures UTC dates of supplied token observations. Future-dated observations do not '
                   'contribute to age. Absence from a round does not demonstrate revocation or loss of access.',
    }
