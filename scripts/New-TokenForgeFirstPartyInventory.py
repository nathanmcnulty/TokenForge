#!/usr/bin/env python3
"""Build a private evidence inventory offline. Never resolve by registration or collect tokens."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from tokenforge_lib.inventory_inputs import encoded, read, sha, unique
from tokenforge_lib.inventory_projection import INVENTORY_MODULES, build

REPO = Path(__file__).resolve().parents[1]
VALIDATE = r'''
param($Repo,$Native,$Ledger,$Definitions,$Overlap,$Flows)
$ErrorActionPreference='Stop'
. (Join-Path $Repo scripts/TokenForgePublicHealth.ps1)
Initialize-TokenForgeHealthRuntime $Native
$null=Get-TokenForgeApplicationMetadata -Path $Ledger -PublicOnly -NativeExecutablePath $Native
$comparison=& (Join-Path $Repo scripts/Compare-TokenForgePermissionIdentifiers.ps1) -CatalogPath $Ledger -PermissionSnapshotPath $Definitions -NativeExecutablePath $Native -IncludeMatches
$comparison | ConvertTo-Json -Depth 100 | Set-Content -LiteralPath $Overlap -Encoding utf8NoBOM
foreach($path in @($Flows | ConvertFrom-Json)){
 if($path.EndsWith('.sqlite')){throw 'Export the selected private flow document with Get-TokenForgeFlowEvidence first.'}
 [TokenForge.Core.FlowEvidencePolicy]::ValidateDocument([IO.File]::ReadAllText($path))
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('public-ledger', 'graph-definitions', 'native', 'pwsh', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--tenant-inventory', type=Path)
    for key in ('signins', 'flows', 'definitions', 'api-evidence'):
        parser.add_argument('--' + key, type=Path, action='append', default=[])
    parser.add_argument('--lookup')
    args = parser.parse_args()
    output = Path(os.path.abspath(args.output))
    if output.exists() or any(p.is_symlink() for p in (output, *output.parents)):
        raise ValueError('Choose a new unlinked private output directory.')
    files = [args.public_ledger, args.graph_definitions, *args.signins, *args.flows, *args.definitions, *args.api_evidence]
    if args.tenant_inventory:
        files.append(args.tenant_inventory)
    source_bytes = {}
    documents = {}
    for p in files:
        read(p)  # Path/size contract before the immutable read.
        data = p.read_bytes()
        if not 0 < len(data) <= 134217728:
            raise ValueError('Evidence file size outside limit.')
        source_bytes[str(p)] = data
        documents[str(p)] = json.loads(data, object_pairs_hook=unique)
    bindings = {str(index): {'Sha256': sha(source_bytes[str(p)]), 'Bytes': len(source_bytes[str(p)]),
                             'Role': 'PublicLedger' if p == args.public_ledger else 'PinnedGraphDefinitions' if p == args.graph_definitions else 'PrivateEvidence'}
                for index, p in enumerate(files)}
    source_files = [Path(__file__).resolve(), *INVENTORY_MODULES, REPO / 'scripts/TokenForgePublicHealth.ps1', REPO / 'scripts/Compare-TokenForgePermissionIdentifiers.ps1', REPO / 'scripts/TokenForgePublicPermissions.ps1', *sorted((REPO / 'src/TokenForge').rglob('*'))]
    source_hashes = {str(p.relative_to(REPO)): sha(p.read_bytes()) for p in source_files if p.is_file()}
    bindings['Execution'] = {'EngineSha256': source_hashes['scripts/New-TokenForgeFirstPartyInventory.py'], 'SourceOverlaySha256': source_hashes,
                             'NativeSha256': sha(args.native.read_bytes()), 'CredentialLibrarySha256': sha((args.native.parent / 'src/TokenForge/lib/net10.0/TokenForge.Credentials.dll').read_bytes()),
                             'PowerShellSha256': sha(args.pwsh.read_bytes()), 'CompilationProvenance': 'Existing approved runtime pair; these hashes do not assert a new build.'}
    output.mkdir(mode=0o700)
    try:
        with tempfile.TemporaryDirectory(prefix='.validation-', dir=output) as temporary:
            tmp = Path(temporary)
            frozen = {}
            for index, p in enumerate(files):
                copy_path = tmp / ('input-' + str(index) + '.json')
                copy_path.write_bytes(source_bytes[str(p)]);copy_path.chmod(0o400)
                frozen[str(p)] = copy_path
            script = tmp / 'validate.ps1'
            script.write_text(VALIDATE)
            command = [str(args.pwsh), '-NoProfile', '-NonInteractive', '-File', str(script), str(REPO), str(args.native),
                       str(frozen[str(args.public_ledger)]), str(frozen[str(args.graph_definitions)]), str(tmp / 'overlap.json'), json.dumps([str(frozen[str(p)]) for p in args.flows])]
            checked = subprocess.run(command, capture_output=True, timeout=300)
            if checked.returncode:
                raise ValueError('Existing public/flow validators refused the inputs; private details suppressed.')
            # Comparator validation has accepted the complete Graph snapshot and public ledger.
            overlap = read(tmp / 'overlap.json')
            bindings['ValidatedGraphOverlap'] = {'MatchedIdentifiers': overlap['Counts']['MatchedIdentifiers'], 'Sha256': sha((tmp / 'overlap.json').read_bytes())}
        inventory, queue = build(documents[str(args.public_ledger)], documents[str(args.graph_definitions)],
                                 documents[str(args.tenant_inventory)] if args.tenant_inventory else None,
                                 [documents[str(p)] for p in args.signins], [documents[str(p)] for p in args.flows],
                                 [documents[str(p)] for p in args.definitions], [documents[str(p)] for p in args.api_evidence], bindings)
        if any(sha((REPO / p).read_bytes()) != digest for p, digest in source_hashes.items()):
            raise ValueError('Executing source changed during projection.')
        if any(p.read_bytes() != source_bytes[str(p)] for p in files):
            raise ValueError('Input evidence changed during projection.')
        for filename, doc in [('inventory.json', inventory), ('review-queue.json', queue)]:
            path = output / filename
            with path.open('xb') as stream:
                os.chmod(path, 0o600)
                stream.write(encoded(doc))
        lines = ['# First-Party Inventory v1 — private', '', json.dumps(inventory['Counts'], sort_keys=True), '',
                 'Evidence remains typed. Directory ownership does not imply token issuance; issuance does not imply API access.', '',
                 '## Coverage', '', json.dumps(inventory['SignInCoverage'], sort_keys=True), '',
                 '## Remaining review', '', *['- ' + x for x in inventory['Notices']], '',
                 'The full identifier evidence and review queue are in the adjacent private JSON files. No raw events or token material are copied.', '']
        report = output / 'report.md'
        report.write_text('\n'.join(lines));report.chmod(0o600)
        if args.lookup:
            try:
                lookup = str(uuid.UUID(args.lookup))
            except ValueError:
                lookup = args.lookup
            selected = {key: value for key, value in inventory['Identifiers'].items() if value['Identifier'] == lookup}
            print(json.dumps({'Matches': selected, 'NoMatchMeans': 'Unresolved, not proof of non-app identity.'}, sort_keys=True, indent=2))
        else:
            print(json.dumps({'Privacy': 'Private', 'Counts': inventory['Counts'], 'Notices': inventory['Notices']}, sort_keys=True))
    except BaseException:
        failure = output / 'FAILED'
        failure.write_text('Not a completed inventory. Retain and investigate; no publication.\n');failure.chmod(0o600)
        raise


if __name__ == '__main__':
    main()
