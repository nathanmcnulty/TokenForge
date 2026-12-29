"""One offline fixture for CLI, stdio MCP and both source bindings."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS.parent / "python/src"))
from tokenforge_catalog import PublishedCatalog

FIXTURE = TESTS / "fixtures/catalog-binding-contract.json"
MCP = runpy.run_path(str(TESTS / "PublishedCatalogMcp.test.py"))
MARKER = "synthetic-path-marker-"
POWERSHELL = r"""
param($Module, $Executable, $Fixture, $Revision)
$ErrorActionPreference = 'Stop'
Import-Module $Module
$contract = Get-Content -Raw -LiteralPath $Fixture | ConvertFrom-Json -AsHashtable
$catalog = @{ NativeExecutablePath = $Executable; CatalogRevision = $Revision; SnapshotPath = 'valid' }
foreach ($case in $contract.startup + $contract.searches) {
    $query = $catalog.Clone()
    if ($case.snapshot) {
        $query.SnapshotPath = $case.snapshot
        $query.Check = $true
        if ($case.Contains('trustedManifestPath')) { $query.TrustedManifestPath = $case.trustedManifestPath }
    } else {
        $query += $case.arguments
    }
    $rows = [Collections.Generic.List[object]]::new()
    try {
        Find-TokenForgeApplicationEvidence @query -ErrorAction Continue | ForEach-Object { $rows.Add($_) }
    } catch {
        if ($case.Contains('count') -or $rows.Count -or $_.Exception.Message.Contains('synthetic-path-marker-')) { throw }
        if ($case.localValidation) {
            if ($_.Exception -isnot [Management.Automation.ParameterBindingException]) { throw }
        } elseif ($_.Exception.Data['Code'] -cne $contract.code -or
                  $_.Exception.Data['Reason'] -cne $case.reason -or
                  $_.Exception.Message -cnotlike '*Details suppressed.' -or
                  $_.FullyQualifiedErrorId -cne $_.Exception.Message) { throw }
        'null'
        continue
    }
    if ($rows.Count -ne 1) { throw 'Expected one result.' }
    ConvertTo-Json -InputObject $rows[0] -Compress -Depth 32
}
"""


def check_failure(case, cli, code, invoke):
    assert cli.returncode == 1 and not cli.stdout and MARKER.encode() not in cli.stderr
    diagnostic = json.loads(cli.stderr)
    assert diagnostic["SchemaVersion"] == 1 and diagnostic["Succeeded"] is False
    assert diagnostic["Code"] == code and diagnostic["Message"]
    assert diagnostic.get("Reason") == case.get("reason")
    try:
        invoke()
    except subprocess.CalledProcessError as error:
        assert not case.get("localValidation") and error.code == code
        assert error.reason == case.get("reason")
        assert MARKER not in str(error) + repr(error)
        assert (error.returncode, error.stdout, error.stderr) == (1, b"", cli.stderr)
    except ValueError as error:
        assert case.get("localValidation") and type(error) is ValueError
    else:
        raise AssertionError("Python accepted an invalid request")


def check_search(case, powershell, command, client, catalog, code):
    args = case["arguments"]
    flags = {"appId": "--id", "pageSize": "--page-size"}
    options = [item for k, v in args.items() for item in (flags.get(k, "--" + k), str(v))]
    python_keys = {"appId": "app_id", "pageSize": "page_size"}
    kwargs = {python_keys.get(k, k): v for k, v in args.items()}
    cli = subprocess.run(command + options, capture_output=True, timeout=10)
    if "rpcError" in case:
        assert powershell is None
        check_failure(case, cli, code, lambda: catalog.search(**kwargs))
        response = client.call("search_applications", args)
        assert "result" not in response and response["error"]["code"] == case["rpcError"]
        assert response["error"]["message"] and MARKER not in json.dumps(response)
        return

    assert cli.returncode == 0 and not cli.stderr
    result = json.loads(cli.stdout)
    assert result == client.result("search_applications", args) == catalog.search(**kwargs) == powershell
    assert result["Count"] == case["count"] and result["NextOffset"] is None
    assert result["Offset"] == args.get("offset", 0) and result["PageSize"] == args.get("pageSize", 25)
    ids = [args["appId"].lower()] if case["count"] > result["Offset"] else []
    assert [row["AppId"] for row in result["Applications"]] == ids


def check(executable, root):
    fixture = json.loads(FIXTURE.read_bytes())
    for name in ("valid", "invalid"):
        snapshot = root / name
        snapshot.mkdir()
        revision = MCP["CATALOG"]["contract_fixture"](snapshot)["revision"]
    (root / "invalid/applications.json").write_text('{"synthetic-path-marker-content":')
    script = root / "query.ps1"
    script.write_text(POWERSHELL, encoding="utf-8")
    ps = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", script,
                         TESTS.parent / "src/TokenForge/TokenForge.psd1", executable, FIXTURE, revision],
                        cwd=root, capture_output=True, timeout=60)
    assert ps.returncode == 0 and not ps.stderr, ps.stderr
    results = map(json.loads, ps.stdout.splitlines())

    def command(operation, snapshot):
        return [executable, "catalog", operation, "--snapshot", root / snapshot, "--revision", revision]

    for case in fixture["startup"]:
        assert next(results) is None
        name = case["snapshot"]
        manifest = case.get("trustedManifestPath")
        options = ["--trusted-manifest", manifest] if manifest is not None else []
        cli, mcp = (subprocess.run(command(op, name) + options, input=b"", capture_output=True, timeout=10)
                    for op in ("check", "mcp"))
        assert (mcp.returncode, mcp.stdout, mcp.stderr) == (1, b"", cli.stderr)
        check_failure(case, cli, fixture["code"], lambda: PublishedCatalog(
            root / name, revision, executable=executable, trusted_manifest=manifest).check())

    catalog = PublishedCatalog(root / "valid", revision, executable=executable)
    with subprocess.Popen(command("mcp", "valid"), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          bufsize=0) as server:
        try:
            client = MCP["Client"](server)
            MCP["initialize_client"](client)
            for case, powershell in zip(fixture["searches"], results, strict=True):
                check_search(case, powershell, command("search", "valid"), client, catalog, fixture["code"])
            server.stdin.close()
            assert server.wait(timeout=5) == 0
        finally:
            if server.poll() is None:
                server.kill()
    print("CLI, MCP, Python and PowerShell binding contract passed.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix=MARKER) as directory:
        check(Path(sys.argv[1]).resolve(strict=True), Path(directory))
