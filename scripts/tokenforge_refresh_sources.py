"""Compare per-source evidence contributions within each evidence category."""

from collections import Counter, defaultdict

from tokenforge_offline_catalog import canonical


class SourceCoverage:
    def __init__(self):
        self.sources = {}
        self.records = Counter()
        self.artifacts = defaultdict(set)

    def _record(self, source, artifact):
        self.records[source] += 1
        if artifact:
            self.artifacts[source].add(artifact)
        return self.sources.setdefault(source, defaultdict(set))

    def scopes(self, category, location, artifact, pair, scope_lists):
        units = self._record((category, location), artifact)
        units['pairsWithEvidence'].add(pair)
        for scopes in scope_lists:
            if scopes is not None:
                units['pairsWithKnownScopes'].add(pair)
                units['namedPairScopes'].update((*pair, scope) for scope in scopes)

    def configuration(self, app, field, claim, catalog_files):
        source = claim['source']
        kind = source['kind']
        # Public URLs identify publications. A private capture is named only by its digest.
        location = source.get('url') or source.get('path') or source.get('sha256')
        artifact = source.get('sha256') or catalog_files.get(source.get('path'))
        units = self._record(('configuration', f'{kind} {location}' if location else kind), artifact)
        units['fieldsWithEvidence'].add((app, field))
        units['fieldValues'].add((app, field, canonical(claim['value'])))

    def totals(self):
        totals = defaultdict(Counter)
        for (category, _), dimensions in self.sources.items():
            for dimension, units in dimensions.items():
                totals[category, dimension].update(units)
        return totals


def compare_sources(before, after):
    baseline = before.totals()
    current = after.totals()
    category_totals = defaultdict(dict)
    for category, dimension in sorted(baseline.keys() | current.keys()):
        old = baseline[category, dimension].keys()
        new = current[category, dimension].keys()
        category_totals[category][dimension] = {
            'baseline': len(old), 'current': len(new), 'added': len(new - old), 'removed': len(old - new),
        }

    sources = []
    for key in sorted(before.sources.keys() | after.sources.keys()):
        category, location = key
        old_units = before.sources.get(key, {})
        new_units = after.sources.get(key, {})
        dimensions = {}
        for name in sorted(old_units.keys() | new_units.keys()):
            old = old_units.get(name, set())
            new = new_units.get(name, set())
            old_total = baseline[category, name]
            new_total = current[category, name]
            dimensions[name] = {
                'baseline': len(old), 'current': len(new),
                'addedToSource': len(new - old), 'removedFromSource': len(old - new),
                'newToEvidenceCategory': len(new - old_total.keys()),
                'removedFromEvidenceCategory': len(old - new_total.keys()),
                'onlyCurrentSource': sum(new_total[unit] == 1 for unit in new),
            }
        sources.append({'category': category, 'source': location, 'baselineRecords': before.records[key],
                        'currentRecords': after.records[key],
                        'baselineArtifactSha256': sorted(before.artifacts.get(key, ())),
                        'currentArtifactSha256': sorted(after.artifacts.get(key, ())), 'units': dimensions})
    return dict(category_totals), sources
