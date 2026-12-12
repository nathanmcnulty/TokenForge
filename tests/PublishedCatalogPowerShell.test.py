"""Exercise the extracted module and a separately supplied Linux executable."""
import json
from pathlib import Path
import runpy
import shlex
import subprocess
import sys
import tempfile

CONTRACT = runpy.run_path(str(Path(__file__).with_name("PublishedCatalogSearch.test.py")))

SMOKE = r"""
param(
    $Manifest, $Executable, $Snapshot = './Published snapshot',
    $ContractPath = './contract.json', $TrustedManifest, $ExpectRefusal, $BadPageExecutable,
    $WrongProjectionExecutable, $DepthSnapshot
)
Import-Module -Name $Manifest -ErrorAction Stop
$contract = Get-Content -LiteralPath $ContractPath -Raw | ConvertFrom-Json -AsHashtable
$catalog = @{
    SnapshotPath = $Snapshot
    CatalogRevision = $contract.revision.ToUpperInvariant()
    NativeExecutablePath = $Executable
}

function Assert-TerminatingError($Arguments, $ExpectedMessage) {
    $rows = [Collections.Generic.List[object]]::new()
    try {
        Find-TokenForgeApplicationEvidence @Arguments -ErrorAction Continue |
            ForEach-Object { $rows.Add($_) }
    } catch {
        if ($ExpectedMessage -and $_.Exception.Message -cne $ExpectedMessage) { throw }
        if ($rows.Count -eq 0) { return }
    }
    throw 'Expected a terminating error with no result.'
}

if ($TrustedManifest) { $catalog.TrustedManifestPath = $TrustedManifest }
if ($ExpectRefusal) {
    Assert-TerminatingError $catalog
    Assert-TerminatingError ($catalog + @{Lookup=$true; AppId=$contract.details[0].arguments.appId})
    return
}

foreach ($kind in 'searches', 'details') {
    foreach ($case in $contract[$kind]) {
        $query = @{}
        foreach ($entry in $case.arguments.GetEnumerator()) {
            $parameter = switch ($entry.Key) {
                'scopes' { 'Scope' }
                default { $entry.Key }
            }
            $query[$parameter] = $entry.Value
        }
        if ($kind -eq 'details') { $query.Lookup = $true }
        $result = @(Find-TokenForgeApplicationEvidence @catalog @query)
        if ($result.Count -ne 1) { throw 'Expected one result envelope.' }
        ConvertTo-Json -InputObject $result[0] -Depth 32 -Compress
    }
}

$validLookup = $catalog + @{Lookup=$true; AppId=$contract.details[0].arguments.appId}
$batchIds = @($contract.details[0].arguments.appId.ToUpperInvariant(), $contract.details[-1].arguments.appId,
              '00000000-0000-4000-8000-000000000001', $contract.details[0].arguments.appId)
foreach ($include in $false, $true) {
    $batch = Find-TokenForgeApplicationEvidence @catalog -AppIds $batchIds -IncludeNonVerified:$include
    if ($batch.Results.Length -ne $batchIds.Length) { throw 'Batch result count differs.' }
    for ($index = 0; $index -lt $batchIds.Length; $index++) {
        $single = Find-TokenForgeApplicationEvidence @catalog -Lookup -AppId $batchIds[$index] -IncludeNonVerified:$include
        $row = $batch.Results[$index]
        if ($row.AppId -cne $batchIds[$index].ToLowerInvariant() -or
            (ConvertTo-Json -InputObject $row.Result -Compress -Depth 32) -cne
            (ConvertTo-Json -InputObject $single -Compress -Depth 32)) { throw 'Batch lookup differs from single result.' }
    }
}
Assert-TerminatingError ($catalog + @{AppIds=@($batchIds[0]) * 26})
if ($BadPageExecutable) {
    $page = Find-TokenForgeApplicationEvidence @catalog -IncludeNonVerified -Projection Compact -PageSize 2
    $next = Find-TokenForgeApplicationEvidence @catalog -IncludeNonVerified -Projection Compact -PageSize 2 -Offset $page.NextOffset
    if ($page.Count -ne 4 -or $page.NextOffset -ne 2 -or $next.Count -ne 4 -or $null -ne $next.NextOffset) {
        throw 'Unexpected page boundaries.'
    }
    $rows = @($page.Applications) + @($next.Applications)
    if (($rows.AppId -join ',') -cne ($contract.searches[1].ids -join ',') -or
        @($rows | Where-Object { !$_.Contains('MatchedNames') -or $_.Contains('MatchingEvidence') }).Count) {
        throw 'Unexpected compact candidate rows.'
    }
    $past = Find-TokenForgeApplicationEvidence @catalog -Offset 2147483647
    if ($past.Count -ne 3 -or $past.Applications.Length -ne 0 -or $past.PageSize -ne 25 -or $null -ne $past.NextOffset) {
        throw 'Unexpected empty page.'
    }
    Assert-TerminatingError ($validLookup + @{PageSize=2})
    $badPage = $catalog.Clone()
    $badPage.NativeExecutablePath = $BadPageExecutable
    Assert-TerminatingError ($badPage + @{PageSize=2})
}
if ($WrongProjectionExecutable) {
    $wrong = $catalog.Clone()
    $wrong.NativeExecutablePath = $WrongProjectionExecutable
    Assert-TerminatingError ($wrong + @{Projection='Compact'})
}
foreach ($entry in @{
    SnapshotPath='./Missing snapshot'
    NativeExecutablePath='./Missing executable'
    CatalogRevision='invalid'
}.GetEnumerator()) {
    $bad = $validLookup.Clone()
    $bad[$entry.Key] = $entry.Value
    Assert-TerminatingError $bad
}
$badSearch = $catalog.Clone()
$badSearch.SnapshotPath = './Missing snapshot'
Assert-TerminatingError $badSearch

foreach ($invalidLedgerScope in 'synthetic:Read', 'synthetic/Read') {
    $ledger = @{Path='./Unused ledger.json'; Scope=@('Read', $invalidLedgerScope)}
    Assert-TerminatingError $ledger 'Ledger scope names must match ^[A-Za-z0-9_.-]{1,256}$.'
}
if ($DepthSnapshot) {
    $deep = $catalog.Clone()
    $deep.SnapshotPath = $DepthSnapshot
    $id = $contract.details[0].arguments.appId
    $lookup = Find-TokenForgeApplicationEvidence @deep -Lookup -AppId $id
    $compact = Find-TokenForgeApplicationEvidence @deep -Projection Compact -AppId $id
    $batch = Find-TokenForgeApplicationEvidence @deep -AppIds @($id, $id)
    foreach ($result in $lookup, $compact, $batch.Results[1].Result) {
        $extra = $result.Applications[0].VerificationEvidence.Extra
        for ($level = 0; $level -lt 59; $level++) {
            if ($extra -isnot [array] -or $extra.Length -ne 1) { throw 'Lost nested evidence.' }
            $extra = $extra[0]
        }
        if ($extra -cne 'leaf') { throw 'Unexpected nested evidence value.' }
    }
}
"""


def check(manifest, executable):
    with tempfile.TemporaryDirectory(prefix="tokenforge powershell ") as directory:
        root = Path(directory)
        snapshot = root / "Published snapshot"
        snapshot.mkdir()
        data = CONTRACT["contract_fixture"](snapshot)
        for case in data["searches"]:
            if "scopes" in case["arguments"]:
                case["arguments"]["scopes"].append("Read")
        app_id = data["details"][0]["ids"][0]
        scope = "api://synthetic/Lantern.Read"
        resource_id = CONTRACT["RESOURCE"]
        metadata = snapshot / "applications.json"
        document = json.loads(metadata.read_bytes())
        record = document["Applications"][app_id]["Records"]["Discovery///"]
        record["Attributes"]["SourceClaims"][0]["Grants"].append(
            {"ResourceId": resource_id, "Scopes": [scope]}
        )
        metadata.write_text(json.dumps(document), encoding="utf-8")
        data["searches"].append({
            "label": "resource-qualified scope",
            "arguments": {"resourceId": resource_id, "scopes": [scope]},
            "ids": [app_id],
        })
        (root / "contract.json").write_text(json.dumps(data), encoding="utf-8")
        script = root / "Check catalog.ps1"
        script.write_text(SMOKE, encoding="utf-8")
        bad_page = root / "Synthetic page response"
        invalid = json.dumps({"SchemaVersion": 1, "CatalogRevision": data["revision"], "Count": 3,
                              "Offset": 0, "PageSize": 2, "NextOffset": 1, "Applications": [{}, {}]})
        bad_page.write_text(f"#!/bin/sh\nprintf '%s' {shlex.quote(invalid)}\n", encoding="utf-8")
        bad_page.chmod(0o700)
        wrong_projection = root / "Synthetic full response"
        full = json.dumps({"SchemaVersion": 1, "CatalogRevision": data["revision"], "Count": 1,
                           "Applications": [{"MatchingEvidence": []}]})
        wrong_projection.write_text(f"#!/bin/sh\nprintf '%s' {shlex.quote(full)}\n", encoding="utf-8")
        wrong_projection.chmod(0o700)
        depth_snapshot = root / "Nested evidence snapshot"
        depth_snapshot.mkdir()
        CONTRACT["contract_fixture"](depth_snapshot)
        evidence_path = depth_snapshot / "applications.verified-evidence.json"
        evidence = json.loads(evidence_path.read_bytes())
        extra = "leaf"
        for _ in range(59):
            extra = [extra]
        evidence["Applications"][app_id]["Extra"] = extra
        evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
        process = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-File", script, manifest, executable,
             "-BadPageExecutable", bad_page, "-WrongProjectionExecutable", wrong_projection,
             "-DepthSnapshot", depth_snapshot],
            cwd=root, capture_output=True, text=True, timeout=120, check=False,
        )
        assert process.returncode == 0, process.stderr
        assert not process.stderr, process.stderr
        for line, case in zip(process.stdout.splitlines(), data["searches"] + data["details"], strict=True):
            CONTRACT["check_contract_result"](json.loads(line), case, data["revision"])
    print("Extracted PowerShell module passed synthetic lookup, search, and terminating error checks.")


if __name__ == "__main__":
    manifest, executable = (Path(argument).resolve(strict=True) for argument in sys.argv[1:])
    check(manifest, executable)
