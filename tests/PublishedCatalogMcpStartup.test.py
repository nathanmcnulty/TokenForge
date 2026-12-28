"""Verify CLI routing, offline catalog preflight and redacted startup diagnostics."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from threading import Barrier


def check_startup_errors(snapshot, revision):
    a1 = runpy.run_path(str(Path(__file__).with_name("PublishedCatalogSearch.test.py")))
    a1["contract_fixture"](snapshot)
    manifest = snapshot / "trusted-manifest.json"
    manifest.write_text(json.dumps({
        "SchemaVersion": 1, "CatalogRevision": revision,
        "Files": {name: hashlib.sha256((snapshot / name).read_bytes()).hexdigest() for name in a1["FILES"]},
    }), encoding="utf-8")

    def run(operation, *options, expected_revision=revision):
        command = [*sys.argv[1:], "catalog", operation, "--snapshot", str(snapshot), "--revision", expected_revision]
        return subprocess.run([*command, *options], input="", capture_output=True, text=True, timeout=10)

    expected = {
        "SchemaVersion": 1, "Succeeded": True, "CatalogRevision": revision,
        "ManifestValidated": False, "VerifiedApplicationCount": 3,
        "NonVerifiedApplicationCount": 1, "ScopeEvidenceLoaded": False,
    }
    for options in ((), ("--trusted-manifest", str(manifest))):
        process = run("check", *options)
        assert process.returncode == 0 and not process.stderr
        assert json.loads(process.stdout) == {**expected, "ManifestValidated": bool(options)}
        assert "synthetic-path-marker-" not in process.stdout

    unexpected = run("check", "--batch-catalog-lookups")
    assert unexpected.returncode == 1 and not unexpected.stdout
    assert "Catalog check accepts" in json.loads(unexpected.stderr)["Message"]

    def check_error(reason, *options, message=None, expected_revision=revision):
        check, mcp = (run(operation, *options, expected_revision=expected_revision) for operation in ("check", "mcp"))
        assert (check.returncode, check.stdout, check.stderr) == (mcp.returncode, mcp.stdout, mcp.stderr)
        assert check.returncode == 1 and not check.stdout
        assert "synthetic-path-marker-" not in check.stderr
        assert "synthetic-content-marker" not in check.stderr
        error = json.loads(check.stderr)
        assert error["Code"] == "OperationFailed" and error["Reason"] == reason, error
        if message is not None:
            assert error["Message"] == message, error

    trusted = ("--trusted-manifest", str(manifest))
    check_error("InvalidCatalogInput", *trusted, expected_revision="a" * 40,
                message="--revision does not match the trusted manifest. "
                        "Use the catalog revision in the independently trusted manifest.")
    for name in a1["FILES"]:
        path = snapshot / name
        original = path.read_bytes()
        path.write_bytes(original + b" ")
        check_error("InvalidCatalogInput", *trusted,
                    message=f"The digest of {name} does not match the trusted manifest. "
                            "Restore that file from the pinned revision.")
        path.write_bytes(original)

    original_manifest = manifest.read_bytes()
    manifest.write_text('{"CatalogRevision":"synthetic-content-marker"}', encoding="utf-8")
    check_error("InvalidCatalogInput", *trusted,
                message="Check the published catalog files, revision and any explicitly supplied manifest.")
    manifest.write_bytes(original_manifest)

    evidence = snapshot / "applications.verified-evidence.json"
    evidence.unlink()

    for content, reason in (
        (None, "MissingCatalogInput"),
        ('{"synthetic-content-marker":', "InvalidCatalogInput"),
        ('{"synthetic-content-marker":true}', "InvalidCatalogInput"),
    ):
        if content is not None:
            evidence.write_text(content, encoding="utf-8")
        check_error(reason)


def check_scope_descriptions(snapshot):
    scope = runpy.run_path(str(Path(__file__).with_name("PublishedCatalogScopeEvidence.test.py")))
    scope["CATALOG"]["fixture"](snapshot, [(scope["RESOURCE"], ["Claim.Read"])])
    files = {name: scope["digest"](snapshot / name) for name in scope["CATALOG"]["FILES"]}
    disclaimer = json.loads(scope["PUBLIC_FIXTURE"].read_bytes())["Disclaimer"]
    request = scope["request"]
    messages = (request("initialize", {"protocolVersion": "2025-11-25"}, id=1)
                + request("notifications/initialized") + request("tools/list", id=2))
    manifest, data = snapshot / "trusted.json", snapshot / "evidence.json"
    for version, option, pin, document in (
        (2, "--public-scope-export", "PublicScopeExportSha256",
         {"SchemaVersion": 1, "Disclaimer": disclaimer, "Observations": []}),
        (3, "--private-scope-audit", "PrivateAuditSha256", {
            "format": "TokenForgeObservedClientAudit", "schemaVersion": 1, "disclaimer": disclaimer,
            "catalog": {"commit": scope["REVISION"], "verifiedIds": [],
                        "sources": [{"path": name, "sha256": digest} for name, digest in files.items()]},
            "scopeSources": [], "clients": [], "pairs": [],
            "coverage": {"clients": 0, "pairs": 0, "observations": 0},
        }),
    ):
        scope["write"](data, document)
        scope["write"](manifest, {"SchemaVersion": version, "CatalogRevision": scope["REVISION"],
                                  "Files": files, pin: scope["digest"](data)})
        output = subprocess.check_output([*sys.argv[1:], "catalog", "mcp", "--snapshot", snapshot,
                                          "--revision", scope["REVISION"], "--trusted-manifest", manifest,
                                          option, data, "--batch-catalog-lookups", "--evidence-summary"],
                                         input=messages, text=True, timeout=10)
        tools = {t["name"]: t["description"] for t in json.loads(output.splitlines()[1])["result"]["tools"]}
        assert "EvidenceSummary" in tools["get_application"]
        assert "EvidenceSummary" not in tools["get_applications"]
        for name in ("get_scope_evidence", "get_scope_evidence_batch"):
            description = tools[name]
            assert "EvidenceSummary" in description
            if version == 3:
                assert all(word in description for word in ("Audit", "metadata", "consent", "provenance")), description
            else:
                assert "anonymous" in description and "Audit" not in description, description


def check_catalog_usage():
    for operation, repeatable in (("get", None), ("check", None), ("mcp", None),
                                  ("search", "--scope"), ("get-many", "--id"), ("get-scope-many", "--pair")):
        command = [*sys.argv[1:], "catalog", operation]
        result = subprocess.run([*command, "--snapshot", "one", "--snapshot", "two"],
                                capture_output=True, text=True, timeout=10)
        assert result.returncode == 1 and not result.stdout
        message = json.loads(result.stderr)["Message"]
        assert "only be specified once" in message
        for flag in ("--scope", "--id", "--pair"):
            assert (flag in message) == (flag == repeatable), message
        if operation in ("get", "check", "mcp"):
            help_text = subprocess.check_output([*command, "--help"], text=True, timeout=10)
            assert "--private-scope-audit" in help_text and "version 3" in help_text
            if operation == "mcp":
                assert "get_scope_evidence_batch" in help_text


def check_evidence_inputs(root):
    source = root / "input.json"
    database = root / "state" / "scopes.sqlite"

    def invoke(operation, *args):
        return subprocess.run([*sys.argv[1:], "evidence", operation, "--database", database, "--input", source, *args],
                              capture_output=True, text=True, timeout=10)

    for operation, data, options in (
        ("import", None, ()), ("update", "{", ()), ("import", '{"SchemaVersion":1,"Observations":[{}]}', ()),
        ("plan", "[]", ("--batch-size", "0")), ("plan", "[]", ("--batch-size", "1001")),
        ("plan", '["bad"]', ("--batch-size", "1")), ("cohort", "{}", ("--batch-size", "1")),
        ("cohort", "{}", ("--batch-size", "invalid")),
    ):
        if data is not None:
            source.write_text(data, encoding="utf-8")
        result = invoke(operation, *options)
        assert result.returncode == 1 and not result.stdout and not database.exists(), (operation, options)
    assert not list(database.parent.glob(".evidence-*"))
    with source.open("wb") as stream:
        stream.truncate(8 * 1024 * 1024 + 1)
    assert invoke("plan", "--batch-size", "1").returncode == 1 and not database.exists()
    # A FIFO reports zero length but can still deliver valid JSON. Reject data beyond
    # the measured length without relying on timing a concurrent file append.
    source.unlink()
    os.mkfifo(source)
    with subprocess.Popen([sys.executable, "-c", "import sys; open(sys.argv[1], 'w').write('[]')", source]) as writer:
        try:
            result = invoke("plan", "--batch-size", "1")
            assert result.returncode == 1 and not database.exists()
        finally:
            if writer.poll() is None:
                writer.kill()
    source.unlink()
    source.write_text('["11111111-1111-1111-1111-111111111111"]', encoding="utf-8-sig")
    assert invoke("plan", "--batch-size", "1000").returncode == 0 and database.is_file()


def check_concurrent_evidence(root):
    database = root / "first.sqlite"
    assert not database.exists()
    clients = ["11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"]
    resource = "00000003-0000-0000-c000-000000000000"
    writers = []
    for client in clients:
        pair = {"ClientId": client, "ResourceId": resource}
        observation = dict(pair, Outcome="Failed", ObservedAt="2026-10-07T00:00:00Z",
                           TenantFingerprint="a" * 64, PrincipalFingerprint="b" * 64)
        cohort = dict(Format="TokenForgeResearchCohort", SchemaVersion=1, CreatedAt=observation["ObservedAt"],
                      TenantFingerprint="a" * 64, PrincipalFingerprint="b" * 64, CatalogHash="c" * 64,
                      InventoryHash="d" * 64, Authority="example.test", Protocols=["OAuth2V2Pkce"],
                      MaxRedirects=1, ExploreAllFlows=True, Pairs=[pair])
        for operation, data, flags in (("import", {"SchemaVersion": 1, "Observations": [observation]}, ()),
                                       ("cohort", cohort, ("--batch-size", "1"))):
            source = root / f"{operation}-{client}.json"
            source.write_text(json.dumps(data), encoding="utf-8")
            writers.append((operation, "--input", source, *flags))

    def invoke(operation, *options):
        output = subprocess.check_output([*sys.argv[1:], "evidence", operation, "--database", database, *options],
                                         text=True, timeout=15)
        return json.loads(output)

    # Race separate CLI processes on the same absent destination.
    start = Barrier(len(writers))

    def write(args):
        start.wait(timeout=10)
        return invoke(*args)

    with ThreadPoolExecutor(max_workers=len(writers)) as pool:
        results = list(pool.map(write, writers))
    assert [result["Imported"] for result in results[::2]] == [1, 1]
    assert sorted(row["ClientId"] for row in invoke("export")["Observations"]) == clients
    plans = [result["PlanId"] for result in results[1::2]]
    assert len(set(plans)) == 2
    for client, plan in zip(clients, plans, strict=True):
        exported = invoke("cohort-export", "--plan", plan)
        assert exported["PlanId"] == plan
        assert exported["Cohort"]["Pairs"] == [{"ClientId": client, "ResourceId": resource}]
    assert not list(root.glob(".evidence-*"))


def check_adapter(root):
    # A local stand-in reports dispatch without importing PowerShell or authenticating.
    shim = root / "pwsh"
    shim.write_text("#!/bin/sh\nexit 75\n", encoding="utf-8")
    shim.chmod(0o700)

    def run(*args):
        return subprocess.run([*sys.argv[1:], *args], input="", text=True, capture_output=True,
                              env=dict(os.environ, PATH=str(root)), timeout=10)

    for command in (("status",), ("doctor",), ("login",), ("graph", "permissions"), ("research", "export-flows")):
        assert run(*command, "--json").returncode == 75
    for command, operation in (("status", "create"), ("doctor", "get"), ("login", "permissions"), ("graph", "show")):
        assert run(command, operation, "--json").returncode == 1
    for storage in ("Memory", "Passphrase"):
        profile = root / storage
        assert run("profile", "create", "--tenant", "example.onmicrosoft.com",
                   "--storage", storage, "--root", profile).returncode == 0
        token = ("token", "get", "--root", profile, "--scope", "User.Read", "--login-hint", "synthetic-private")
        assert run(*token).returncode == 75
        for extra in (("--browser",), ("--max-candidates", "1"), ("--max-redirects", "1"),
                      ("--timeout-seconds", "60"), ("--resource-id", "11111111-1111-1111-1111-111111111111")):
            result = run(*token, *extra)
            assert result.returncode == 1 and not result.stdout and "synthetic-private" not in result.stderr
            assert json.loads(result.stderr)["Code"] == "UnsupportedAdapterOption"


def check_browser_hint(root):
    plan = root / "plan.json"
    plan.write_text(json.dumps({
        "SchemaVersion": 1, "ExpectedTenantFingerprint": "a" * 64, "ExpectedPrincipalFingerprint": "b" * 64,
        "Request": {"ClientId": "11111111-1111-1111-1111-111111111111",
                    "ResourceId": "00000003-0000-0000-c000-000000000000", "Tenant": "organizations",
                    "ResourceUri": "https://graph.microsoft.com", "RedirectUri": "http://localhost",
                    "Scopes": ["User.Read"], "OAuthScopes": ["https://graph.microsoft.com/User.Read"],
                    "Protocol": "OAuth2V2Pkce"},
    }), encoding="utf-8")
    plan.chmod(0o600)
    # Prevent a real browser launch even if the parser regresses.
    env = dict(os.environ, PATH=str(root), BROWSER="/bin/false", DISPLAY="", WAYLAND_DISPLAY="")
    for hint in ("--interactive", "", "   "):
        result = subprocess.run([*sys.argv[1:], "token", "acquire", "--plan", plan, "--credential", "browser",
                                 "--login-hint", hint], input="", text=True, capture_output=True, env=env, timeout=10)
        assert result.returncode == 1 and json.loads(result.stderr)["Code"] == "InvalidPlan", result.stderr


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python3 tests/PublishedCatalogMcpStartup.test.py <tokenforge command...>")
    with tempfile.TemporaryDirectory(prefix="synthetic-path-marker-") as directory:
        check_startup_errors(Path(directory), "0" * 40)
    check_catalog_usage()
    with tempfile.TemporaryDirectory() as directory:
        check_scope_descriptions(Path(directory))
    if sys.platform == "linux":
        # Repeat with fresh destinations since publication order depends on scheduling.
        for _ in range(4):
            with tempfile.TemporaryDirectory() as directory:
                check_concurrent_evidence(Path(directory))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            check_evidence_inputs(root)
            check_browser_hint(root)
            # A bare dotnet publish does not include the PowerShell adapter.
            if Path(sys.argv[1]).resolve().with_name("scripts").joinpath("tokenforge.ps1").is_file():
                check_adapter(root)
