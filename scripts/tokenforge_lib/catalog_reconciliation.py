"""Stage and validate an offline historical union of retained public catalog applications."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from .catalog_reconciliation_history import compare_applications
from .catalog_reconciliation_inputs import (
    capture_observation, digest, encoded, read, regular, select_permission_overlap, unique,
)


REPO = Path(__file__).resolve().parents[2]
RECONCILIATION_SOURCES = (
    'scripts/Reconcile-TokenForgePublicApplications.py',
    'scripts/tokenforge_lib/catalog_reconciliation.py',
    'scripts/tokenforge_lib/catalog_reconciliation_history.py',
    'scripts/tokenforge_lib/catalog_reconciliation_inputs.py',
)


# Use existing validators and catalog import/export. Import preserves absent IDs;
# Update-TokenForgeApplicationMetadata is deliberately not used for a full replacement.
VALIDATE_MERGE = r'''
param($Repo,$Native,$Baseline,$Exchange,$Observation,$Candidate,$Work)
$ErrorActionPreference='Stop'
. (Join-Path $Repo scripts/TokenForgePublicHealth.ps1)
Initialize-TokenForgeHealthRuntime $Native
$before=Get-TokenForgeApplicationMetadata -Path $Baseline -PublicOnly
[TokenForge.Core.ApplicationCatalogPolicy]::ValidateDocument([IO.File]::ReadAllText($Baseline))
$input=Read-TokenForgeHealthExchange $Exchange
if($input.Health.complete -and $input.Health.candidateCount -gt 0){
 $db=Join-Path $Work catalog.sqlite
 $null=Import-TokenForgeApplicationMetadata -Path $db -InputPath $Baseline -NativeExecutablePath $Native
 $null=Get-TokenForgeApplicationMetadata -Path $Observation -PublicOnly
 $null=Import-TokenForgeApplicationMetadata -Path $db -InputPath $Observation -NativeExecutablePath $Native
 & $Native catalog export --database $db > $Candidate
 if($LASTEXITCODE -ne 0){throw 'Existing native catalog export failed.'}
}
$after=Get-TokenForgeApplicationMetadata -Path $Candidate -PublicOnly
[TokenForge.Core.ApplicationCatalogPolicy]::ValidateDocument([IO.File]::ReadAllText($Candidate))
$download=& (Join-Path $Repo scripts/Export-TokenForgeCatalogDownload.ps1) -InputPath $Candidate -OutputPath (Join-Path (Split-Path $Work) candidate-download.json.gz) -NativeExecutablePath $Native
$download|ConvertTo-Json -Compress|Set-Content (Join-Path $Work download-summary.json) -Encoding utf8NoBOM
[ordered]@{Baseline=$before.Applications.Count;Candidate=$after.Applications.Count;Complete=$input.Health.complete}|ConvertTo-Json -Compress
'''


def reconcile(root, output, native, pwsh):
    repo = REPO
    source_pins = {path: digest((repo / path).read_bytes()) for path in RECONCILIATION_SOURCES}
    adapter_sha = source_pins[RECONCILIATION_SOURCES[0]]
    if output.exists():
        raise ValueError('Choose a new immutable output; no overwrite or reset.')
    root = root.resolve()
    baseline = root / 'baseline'
    if (baseline / 'applications.non-verified.json').exists():
        raise ValueError('Split catalog baseline requires Diff-TokenForgePublicCatalog.py.')
    pin = read(regular(root / 'baseline-pin.json'))
    runtime = read(regular(root / 'runtime-equivalence.json'))
    for path in [*runtime['executedFiles'], *pin['files']]:
        if Path(path).is_absolute() or '..' in Path(path).parts:
            raise ValueError('Input inventories require safe relative paths.')
    if any(p.is_symlink() for p in baseline.rglob('*')) or output.resolve().is_relative_to(baseline) or baseline.is_relative_to(output.resolve()):
        raise ValueError('Linked baseline or overlapping output is refused.')
    for path, expected in runtime['executedFiles'].items():
        if digest(regular(repo / path).read_bytes()) != expected:
            raise ValueError('Executed validator/module source changed: ' + path)
    if digest(regular(native).read_bytes()) != runtime['nativeSha256'] or digest(regular(pwsh).read_bytes()) != runtime['powerShellSha256']:
        raise ValueError('Accepted runtime unavailable or changed; no compile/download fallback.')
    for path, item in pin['files'].items():
        data = regular(baseline / path).read_bytes()
        if len(data) != item['bytes'] or digest(data) != item['sha256']:
            raise ValueError('Frozen baseline changed: ' + path)
    if {str(p.relative_to(baseline)) for p in baseline.rglob('*') if p.is_file()} != set(pin['files']):
        raise ValueError('Baseline membership changed.')
    exchange = root / 'public-exchange'
    health = read(regular(exchange / 'health.json'))
    incoming = read(regular(exchange / 'metadata.json'))
    acquisition = read(regular(root / 'acquisition.json'))
    if acquisition['sourceRevision'] != pin['mainCommit']:
        raise ValueError('Capture source revision differs from pinned main.')
    observation = capture_observation(incoming, health, acquisition)
    raw = {}
    for source in acquisition['sources']:
        data = regular(root / 'raw-public-inputs' / (source['name'] + '.json')).read_bytes()
        if digest(data) != source['sha256'] or len(data) != source['bytes']:
            raise ValueError('Frozen public response changed.')
        raw[source['name']] = json.loads(data, object_pairs_hook=unique)
    for source in health['sources']:
        if source['status'] == 'Success':
            capture = [s for s in acquisition['sources'] if s['name'] == source['name']]
            if len(capture) != 1 or capture[0]['sha256'] != source['sha256'] or capture[0]['uri'] != source['uri']:
                raise ValueError('Health observation differs from retained raw input.')
    if health['complete'] and not acquisition['complete']:
        raise ValueError('Incomplete acquisition cannot claim completeness.')
    overlap_path, overlap = select_permission_overlap(baseline, pin['manifest']['ContentSha256'])
    before = read(baseline / 'applications.json')
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    stage = Path(tempfile.mkdtemp(prefix='.reconcile-', dir=output.parent))
    try:
        shutil.copytree(baseline, stage / 'discovery-data')
        work = stage / 'work'
        work.mkdir(mode=0o700)
        observed_path = work / 'captured-observation.json'
        observed_path.write_bytes(encoded(observation))
        script = work / 'validate-merge.ps1'
        script.write_text(VALIDATE_MERGE)
        candidate = stage / 'discovery-data/applications.json'
        result = subprocess.run([str(pwsh), '-NoProfile', '-NonInteractive', '-File', str(script),
                                 str(repo), str(native), str(baseline / 'applications.json'), str(exchange),
                                 str(observed_path), str(candidate), str(work)], capture_output=True, timeout=300, check=False)
        (work / 'validation.stdout').write_bytes(result.stdout)
        (work / 'validation.stderr').write_bytes(result.stderr)
        if result.returncode:
            raise ValueError('Existing validation/import/export refused; inspect retained work log.')
        after = read(candidate)
        old, new = before['Applications'], after['Applications']
        observed = incoming['Applications'] if health['complete'] and health['candidateCount'] else {}
        counts, added, changes, reobserved, disagreements, unresolved = compare_applications(
            old, new, observed, overlap,
        )
        if not health['complete'] or not health['candidateCount']:
            if candidate.read_bytes() != (baseline / 'applications.json').read_bytes():
                raise ValueError('Incomplete/empty input freshened baseline.')
        old_runs = {r['Id']: r for r in before['Runs']}
        new_runs = {r['Id']: r for r in after['Runs']}
        if len(new_runs) != len(after['Runs']) or any(new_runs.get(k) != v for k, v in old_runs.items()):
            raise ValueError('Duplicate runs or historical run changed.')
        for path, item in pin['files'].items():
            if path != 'applications.json' and digest((stage / 'discovery-data' / path).read_bytes()) != item['sha256']:
                raise ValueError('Unrelated published content changed: ' + path)
        quarantine = []
        for source in health['sources']:
            for q in (source.get('adaptation') or {}).get('quarantine', []):
                raw_row = raw[source['name']][q['index']]
                if digest(json.dumps(raw_row, ensure_ascii=False, separators=(',', ':')).encode()) != q['recordSha256']:
                    raise ValueError('Quarantine row differs from frozen public response.')
                quarantine.append({**q, 'source': source['name'], 'rawId': raw[source['name']][q['index']]['AppId'],
                                   'admittedId': None})
        duplicate_versions = sum(len(v) - len({encoded(x) for x in v}) for a in new.values()
                                 for r in a['Records'].values() for v in [r['PreviousVersions']])
        claim_overlaps = [{'id': i, 'claimCount': len(a['Records']['Discovery///']['Attributes'].get('SourceClaims', [])),
                           'distinctLocations': len({c['Location'] for c in a['Records']['Discovery///']['Attributes'].get('SourceClaims', [])})}
                          for i, a in sorted(new.items()) if len(a['Records']['Discovery///']['Attributes'].get('SourceClaims', [])) > 1]
        diff = {'schemaVersion': 1, 'kind': 'TokenForgeHistoricalApplicationReconciliation',
                'policy': 'HistoricalUnion_NoDeletionFromSourceAbsence',
                'bindings': {'main': pin['mainCommit'], 'dataCommit': pin['dataCommit'],
                             'baselineSha256': pin['files']['applications.json']['sha256'],
                             'baselineManifestSha256': pin['files'][pin['manifestPath']]['sha256'],
                             'exchangeManifestSha256': digest((exchange / 'manifest.json').read_bytes()),
                             'permissionOverlapSha256': digest(overlap_path.read_bytes()),
                             'acquisitionSha256': digest((root / 'acquisition.json').read_bytes()),
                             'adapterSha256': adapter_sha},
                'counts': {'baseline': len(old), 'observedAdmissibleCandidates': len(observed), 'candidate': len(new),
                           'additions': len(added), 'contentChanges': len(changes), 'reobservedUnchangedContent': len(reobserved),
                           'removals': 0, 'notObservedRetained': len(set(old) - set(observed)),
                           'duplicateApplicationIds': 0, 'duplicateRunIds': 0, 'duplicateExactHistoricalVersions': duplicate_versions,
                           'sourceDisagreements': len(disagreements), 'multipleSourceClaimIds': len(claim_overlaps), 'quarantinedRows': len(quarantine),
                           'unresolvedClassificationIds': len(unresolved)},
                'snapshot': {'inputComplete': health['complete'], 'inputKind': acquisition['kind'],
                             'observationAt': acquisition['finishedAt'], 'collectorProjectionStartedAt': health['collectedAt'],
                             'baselineUpdatedAt': before['UpdatedAt'], 'candidateUpdatedAt': after['UpdatedAt'],
                             'completeApplicationUniverse': False, 'sources': health['sources'],
                             'rawRetrievals': acquisition['sources']},
                'classifications': dict(counts), 'additions': added, 'changes': changes, 'removals': [],
                'notObservedRetainedIds': sorted(set(old) - set(observed)), 'sourceDisagreements': disagreements,
                'quarantined': quarantine, 'unresolvedIds': unresolved,
                'sourceClaimOverlaps': claim_overlaps,
                'permissionOverlap': {'use': 'ClassificationOnly_NeverDeletion', 'counts': overlap['Counts']},
                'limitations': ['Public corroboration is not tenant identity, ownership, consent or token proof.',
                                'Old PresentInLatestRun flags and dates are retained for unobserved historical records.',
                                'Permission and resource/documentation IDs are not promoted to application identities.']}
        (stage / 'diff.json').write_bytes(encoded(diff))
        lines = ['# Application ledger candidate', '', '**Reconciled into a copy of the published ledger; not replaced with collector output.**', '',
                 'Historical dates, versions and runs are retained. Scope exports and all other published paths are unchanged.', '',
                 '```json', json.dumps(diff['counts'], indent=2), '```', '', '## Additions', '', '| ID | Name | Classification |', '| --- | --- | --- |']
        lines += ['| ' + x['id'] + ' | ' + x['name'].replace('|', '\\|') + ' | ' + x['classification'] + ' |' for x in added]
        lines += ['', '## Content changes', '', '| ID | Fields |', '| --- | --- |']
        lines += ['| ' + x['id'] + ' | ' + ', '.join(x['fields']) + ' |' for x in changes]
        lines += ['', 'All before/after values, source disagreements, quarantines and unresolved classifications are in diff.json.',
                  'Public corroboration is descriptive evidence only. Permission-ID overlap is a classification signal, never a deletion list.',
                  'Absent observations never remove IDs. Incomplete/empty input preserves the baseline bytes and dates.', '']
        (stage / 'review.md').write_text('\n'.join(lines))
        receipt = {'candidateSha256': digest(candidate.read_bytes()), 'diffSha256': digest((stage / 'diff.json').read_bytes()),
                   'candidateBytes': candidate.stat().st_size,
                   'publicDownloadSha256': digest((stage / 'candidate-download.json.gz').read_bytes()), 'counts': diff['counts'], 'scopeExportsUnchanged': True,
                   'publication': 'NotAttempted', 'sourceMain': pin['mainCommit'], 'baselineCommit': pin['dataCommit']}
        (stage / 'receipt.json').write_bytes(encoded(receipt))
        if any(digest((repo / path).read_bytes()) != expected
               for path, expected in (*source_pins.items(), *runtime['executedFiles'].items())):
            raise ValueError('Executed source changed during reconciliation; partial evidence retained.')
        stage.rename(output)
        return receipt
    except BaseException:
        # Retain failed local evidence; never make a partial candidate look complete.
        (stage / 'FAILED').write_text('Not a completed candidate. Inspect work/ logs.\n')
        raise
