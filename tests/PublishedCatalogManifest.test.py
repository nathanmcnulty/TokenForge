"""Exercise trusted manifest loading across public interfaces using synthetic inputs."""

import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CATALOG = runpy.run_path(str(ROOT / "tests/PublishedCatalogSearch.test.py"))
sys.path.insert(0, str(ROOT / "python/src"))
from tokenforge_catalog import PublishedCatalog

REVISION = "fe" * 20
APP = CATALOG["APP"]

POWERSHELL = r"""
param($Executable, $Assembly, $Module, $Revision, $AppId)
$ErrorActionPreference = 'Stop'
Add-Type -Path $Assembly
Import-Module -Name $Module
$catalog = @{
    SnapshotPath = './snapshot'
    CatalogRevision = $Revision
    NativeExecutablePath = $Executable
    TrustedManifestPath = './trusted manifest.json'
}
$direct = [TokenForge.Core.PublishedCatalog]::LoadVerified(
    (Join-Path $PWD 'snapshot'), $Revision, (Join-Path $PWD 'trusted manifest.json'))
if ($direct.Revision -cne $Revision -or $direct.GetApplication($AppId, $false).Count -ne 1) {
    throw 'Unexpected .NET catalog result.'
}
foreach ($query in @(@{}, @{ Lookup = $true; AppId = $AppId })) {
    $result = Find-TokenForgeApplicationEvidence @catalog @query
    if ($result.CatalogRevision -cne $Revision -or $result.Count -ne 1) {
        throw 'Unexpected PowerShell catalog result.'
    }
}
Add-Content -LiteralPath './snapshot/applications.json' -Value ' '
if ($direct.GetApplication($AppId, $false).Count -ne 1) {
    throw 'Loaded .NET catalog changed with disk contents.'
}
try {
    $null = [TokenForge.Core.PublishedCatalog]::LoadVerified(
        (Join-Path $PWD 'snapshot'), $Revision, (Join-Path $PWD 'trusted manifest.json'))
    throw 'Expected .NET load to reject modified bytes.'
} catch {
    if ($_.Exception.InnerException -isnot [IO.InvalidDataException]) { throw }
}
foreach ($query in @(@{}, @{ Lookup = $true; AppId = $AppId })) {
    $failed = $false
    $rows = [Collections.Generic.List[object]]::new()
    try {
        Find-TokenForgeApplicationEvidence @catalog @query | ForEach-Object { $rows.Add($_) }
    } catch { $failed = $true }
    if (-not $failed -or $rows.Count -ne 0) { throw 'Expected a terminating error with no result.' }
}
"""


class ManifestTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="synthetic-manifest-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.snapshot = self.root / "snapshot"
        self.snapshot.mkdir()
        CATALOG["fixture"](self.snapshot, [(CATALOG["RESOURCE"], ["Sample.Read"])])
        evidence = self.snapshot / "applications.verified-evidence.json"
        evidence.write_bytes(b"\xef\xbb\xbf" + evidence.read_bytes())
        self.manifest = self.root / "trusted manifest.json"
        self.receipt = {
            "SchemaVersion": 1,
            "CatalogRevision": REVISION.upper(),
            "Files": {name: hashlib.sha256((self.snapshot / name).read_bytes()).hexdigest()
                      for name in CATALOG["FILES"]},
        }
        self.write_manifest(self.receipt)

    def write_manifest(self, receipt):
        self.manifest.write_text(json.dumps(receipt), encoding="utf-8")

    def run_catalog(self, operation, *, verified=True, revision=REVISION):
        command = [EXECUTABLE, "catalog", operation, "--snapshot", self.snapshot, "--revision", revision]
        if operation == "get":
            command.extend(["--id", APP])
        if verified:
            command.extend(["--trusted-manifest", self.manifest])
        return subprocess.run(command, input=MCP_REQUESTS if operation == "mcp" else "",
                              capture_output=True, text=True, timeout=15)

    def assert_rejected(self, mcp_reason="InvalidCatalogInput", **options):
        for operation in ("search", "get", "mcp"):
            with self.subTest(operation=operation):
                result = self.run_catalog(operation, **options)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertNotIn(str(self.root), result.stderr)
                error = json.loads(result.stderr)
                self.assertEqual(error["Code"], "OperationFailed")
                if operation == "mcp":
                    self.assertEqual(error["Reason"], mcp_reason)

    def test_matching_manifest_cli_mcp_and_python(self):
        for operation in ("search", "get"):
            verified = self.run_catalog(operation, revision=REVISION.upper())
            legacy = self.run_catalog(operation, verified=False)
            self.assertEqual(verified.returncode, 0, verified.stderr)
            self.assertEqual(verified.stdout, legacy.stdout)
        detail = json.loads(verified.stdout)
        self.assertEqual(detail["Count"], 1)
        mcp = self.run_catalog("mcp")
        self.assertEqual(mcp.returncode, 0, mcp.stderr)
        responses = [json.loads(line) for line in mcp.stdout.splitlines()]
        self.assertEqual(responses[-1]["result"]["structuredContent"], detail)
        catalog = PublishedCatalog(self.snapshot, REVISION, executable=EXECUTABLE,
                                   trusted_manifest=self.manifest)
        self.assertEqual(catalog.get_application(APP), detail)
        self.assertEqual(catalog.search(), detail)
        self.manifest.unlink()
        for query in (catalog.search, lambda: catalog.get_application(APP)):
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                query()
            self.assertEqual(caught.exception.stdout, b"")

    def test_mutated_or_missing_each_file(self):
        for name in CATALOG["FILES"]:
            with self.subTest(file=name):
                path = self.snapshot / name
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                self.assert_rejected()
                path.unlink()
                self.assert_rejected("MissingCatalogInput")
                path.write_bytes(original)

    def test_mixed_snapshot_and_wrong_expected_revision(self):
        self.assert_rejected(revision="ab" * 20)
        other = self.root / "other"
        other.mkdir()
        CATALOG["fixture"](other, [(CATALOG["RESOURCE"], ["Sample.Write"])])
        (self.snapshot / "applications.json").write_bytes((other / "applications.json").read_bytes())
        self.assertEqual(self.run_catalog("search", verified=False).returncode, 0)
        self.assert_rejected()

    def test_matching_hashes_do_not_bypass_snapshot_schema_validation(self):
        for name in CATALOG["FILES"]:
            with self.subTest(file=name):
                path = self.snapshot / name
                original = path.read_bytes()
                document = json.loads(original)
                document["SchemaVersion"] += 1
                data = json.dumps(document).encode("utf-8")
                path.write_bytes(data)
                self.write_manifest(dict(self.receipt, Files={
                    **self.receipt["Files"], name: hashlib.sha256(data).hexdigest(),
                }))
                try:
                    self.assert_rejected()
                finally:
                    path.write_bytes(original)

    def test_missing_and_invalid_manifest(self):
        self.manifest.unlink()
        self.assert_rejected("MissingCatalogInput")
        self.manifest.write_text('{"SchemaVersion":', encoding="utf-8")
        self.assert_rejected()
        for files in ({}, dict(self.receipt["Files"], extra="0" * 64),
                      dict(self.receipt["Files"], **{"applications.json": "g" * 64})):
            self.write_manifest(dict(self.receipt, Files=files))
            self.assert_rejected()
        self.write_manifest(dict(self.receipt, SchemaVersion=2))
        self.assert_rejected()
        self.manifest.write_text('{"SchemaVersion":2,' + json.dumps(self.receipt)[1:], encoding="utf-8")
        self.assert_rejected()
        self.manifest.write_bytes(b" " * (16 * 1024) + json.dumps(self.receipt).encode())
        self.assert_rejected()

    def test_dotnet_and_powershell(self):
        script = self.root / "check.ps1"
        script.write_text(POWERSHELL, encoding="utf-8")
        result = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-File", script, EXECUTABLE,
             ASSEMBLY, ROOT / "src/TokenForge/TokenForge.psd1", REVISION, APP],
            cwd=self.root, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")


MCP_REQUESTS = "".join(json.dumps(dict(jsonrpc="2.0", **request)) + "\n" for request in (
    {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25",
                                               "capabilities": {},
                                               "clientInfo": {"name": "manifest-test", "version": "1"}}},
    {"method": "notifications/initialized"},
    {"id": 2, "method": "tools/call", "params": {"name": "get_application", "arguments": {"appId": APP}}},
))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("Usage: PublishedCatalogManifest.test.py TOKENFORGE_EXECUTABLE CATALOG_DLL")
    EXECUTABLE, ASSEMBLY = (Path(argument).resolve(strict=True) for argument in sys.argv[1:])
    unittest.main(argv=sys.argv[:1], verbosity=2)
