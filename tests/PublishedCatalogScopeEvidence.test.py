"""Exercise exact-pair evidence through the native CLI and local MCP."""

import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

CATALOG = runpy.run_path(str(Path(__file__).with_name("PublishedCatalogSearch.test.py")))
APP, RESOURCE, OTHER = (CATALOG[key] for key in ("APP", "RESOURCE", "OTHER"))
REVISION = CATALOG["PIN"]
PUBLIC_FIXTURE = Path(__file__).with_name("fixtures") / "publication/public-canary/scopes.json"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def request(method, params=None, id=None):
    message = {"jsonrpc": "2.0", "method": method}
    if params is not None:
        message["params"] = params
    if id is not None:
        message["id"] = id
    return json.dumps(message) + "\n"


def check(directory, command):
    CATALOG["fixture"](directory, [(RESOURCE, ["Claim.Read"])])
    nonverified_file = directory / "applications.non-verified.json"
    nonverified = json.loads(nonverified_file.read_bytes())
    application = json.loads((directory / "applications.json").read_bytes())["Applications"][APP]
    nonverified["Applications"][OTHER] = {"CatalogRecord": {**application, "AppId": OTHER}}
    write(nonverified_file, nonverified)
    manifest, export = (directory / "trusted.json", directory / "scopes.json")
    public = json.loads(PUBLIC_FIXTURE.read_bytes())
    row = dict(ClientId=APP, ResourceId=RESOURCE, ObservedAt="2026-10-05T08:00:00.0000000+00:00",
               Scopes=["Observed.Read"], Evidence="AnonymousTenantTokenObservation", SignatureValidated=False)
    public["Observations"] = [row, dict(row, Scopes=["Observed.Write"], ObservedAt="2026-10-06T08:00:00Z"),
                              dict(row, ResourceId=OTHER), dict(row, ClientId=OTHER)]
    write(export, public)
    receipt = dict(SchemaVersion=2, CatalogRevision=REVISION,
                   Files={name: digest(directory / name) for name in CATALOG["FILES"]},
                   PublicScopeExportSha256=digest(export))
    write(manifest, receipt)

    def run(operation, *args, with_export=True, revision=REVISION, data=""):
        options = ["--public-scope-export", export, "--trusted-manifest", manifest] if with_export else []
        return subprocess.run([*command, "catalog", operation, "--snapshot", directory, "--revision", revision,
                               *options, *args], input=data, text=True, capture_output=True, timeout=15)

    exact = ("--id", APP, "--resource", RESOURCE)
    cli = run("get", *exact)
    assert cli.returncode == 0 and not cli.stderr, cli
    result = json.loads(cli.stdout)
    preflight = run("check")
    assert preflight.returncode == 0 and not preflight.stderr, preflight
    assert json.loads(preflight.stdout) == {
        "SchemaVersion": 1, "Succeeded": True, "CatalogRevision": REVISION,
        "ManifestValidated": True, "VerifiedApplicationCount": 1,
        "NonVerifiedApplicationCount": 1, "ScopeEvidenceLoaded": True,
    }
    assert result["PublicScopeExportSha256"] == receipt["PublicScopeExportSha256"]
    claims = result["PublishedClaims"]["Applications"][0]["MatchingEvidence"][0]["Claims"]
    assert claims[0]["MatchingGrants"] == [{"ResourceId": RESOURCE, "Scopes": ["Claim.Read"]}]
    observations = result["AnonymousObservations"]
    assert [item["Scopes"] for item in observations] == [["Observed.Read"], ["Observed.Write"]]
    assert [item["ObservedAt"] for item in observations] == ["2026-10-05T08:00:00+00:00", "2026-10-06T08:00:00+00:00"]
    only_observed = json.loads(run("get", "--id", OTHER, "--resource", RESOURCE).stdout)
    assert only_observed["PublishedClaims"]["Count"] == 0 and len(only_observed["AnonymousObservations"]) == 1
    nonverified_match = json.loads(run("get", "--id", OTHER, "--resource", RESOURCE, "--include-non-verified").stdout)
    other_claim, = nonverified_match["PublishedClaims"]["Applications"]
    assert other_claim["AppId"] == OTHER and other_claim["Partition"] == "NonVerified"
    assert nonverified_match["AnonymousObservations"] == only_observed["AnonymousObservations"]
    missing = json.loads(run("get", "--id", OTHER, "--resource", OTHER).stdout)
    assert missing["PublishedClaims"]["Count"] == 0 and missing["AnonymousObservations"] == []

    handshake = (request("initialize", {"protocolVersion": "2025-11-25"}, id=1)
                 + request("notifications/initialized") + request("tools/list", id=2))

    def call(tool, args, id):
        return request("tools/call", {"name": tool, "arguments": args}, id=id)

    arguments = {"appId": APP, "resourceId": RESOURCE}
    calls = (call("get_scope_evidence", arguments, 3)
             + call("get_scope_evidence", {"appId": APP}, 4)
             + call("get_application", {"appId": APP}, 5))
    enabled = run("mcp", data=handshake + calls)
    default = run("mcp", with_export=False, data=handshake + calls)
    assert enabled.returncode == default.returncode == 0 and not enabled.stderr and not default.stderr
    enabled_lines, default_lines = enabled.stdout.splitlines(), default.stdout.splitlines()
    listing = json.loads(enabled_lines[1])["result"]["tools"]
    assert [tool["name"] for tool in listing] == ["search_applications", "get_application", "get_scope_evidence"]
    assert listing[:-1] == json.loads(default_lines[1])["result"]["tools"]
    output = json.loads(enabled_lines[2])["result"]
    assert output["structuredContent"] == result == json.loads(output["content"][0]["text"])
    structured_only = run("mcp", "--structured-catalog-results", data=handshake + calls)
    assert structured_only.returncode == 0 and not structured_only.stderr
    structured_lines = structured_only.stdout.splitlines()
    assert json.loads(structured_lines[2])["result"] == {"content": [], "structuredContent": result}
    assert structured_lines[:2] == enabled_lines[:2] and structured_lines[3] == enabled_lines[3]
    assert json.loads(default_lines[2])["error"]["message"] == "Unknown catalog tool."
    assert json.loads(enabled_lines[3])["error"]["code"] == -32602
    assert enabled_lines[4] == default_lines[4]

    def rejected(process):
        assert process.returncode == 1 and not process.stdout, process
        assert json.loads(process.stderr)["Code"] == "OperationFailed"
        assert str(directory) not in process.stderr and "synthetic-private" not in process.stderr

    rejected(run("get", *exact, with_export=False))
    rejected(run("get", "--id", APP))
    invalid_option = run("mcp", "--id", APP, data=handshake)
    rejected(invalid_option)
    assert "--public-scope-export" in json.loads(invalid_option.stderr)["Message"], invalid_option
    assert "--structured-catalog-results" in json.loads(invalid_option.stderr)["Message"], invalid_option
    rejected(run("mcp", revision="f" * 40, data=handshake))
    export.write_bytes(export.read_bytes() + b" ")
    rejected(run("get", *exact))
    mcp_error = run("mcp", data=handshake)
    check_error = run("check")
    rejected(mcp_error)
    rejected(check_error)
    assert mcp_error.stderr == check_error.stderr
    diagnostic = json.loads(check_error.stderr)
    assert diagnostic["Reason"] == "InvalidCatalogInput"
    assert diagnostic["Message"] == ("The public scope export digest does not match the trusted manifest. "
                                     "Restore the pinned export or correct --public-scope-export.")

    # Even a matching hash cannot admit fields from a private report.
    for invalid in (dict(row, TenantFingerprint="synthetic-private"),
                    dict(row, SignatureValidated=True),
                    dict(row, ClientId=OTHER, ObservedAt="2026-10-05T08:00:00")):
        write(export, dict(public, Observations=[row, invalid]))
        write(manifest, dict(receipt, PublicScopeExportSha256=digest(export)))
        rejected(run("get", *exact))
        rejected(run("mcp", data=handshake))

    # The retained public-format empty fixture still returns published claims.
    export.write_bytes(PUBLIC_FIXTURE.read_bytes())
    write(manifest, dict(receipt, PublicScopeExportSha256=digest(export)))
    empty_export = json.loads(run("get", *exact).stdout)
    assert empty_export["PublishedClaims"] == result["PublishedClaims"] and empty_export["AnonymousObservations"] == []

    # The exact lookup still validates an unrelated application before returning results.
    nonverified["Applications"][OTHER]["CatalogRecord"]["Records"] = None
    write(nonverified_file, nonverified)
    receipt["Files"][nonverified_file.name] = digest(nonverified_file)
    write(manifest, dict(receipt, PublicScopeExportSha256=digest(export)))
    rejected(run("get", *exact))
    rejected(run("mcp", data=handshake))


def check_private_audit(directory, command):
    CATALOG["fixture"](directory, [(RESOURCE, ["Claim.Read"])])
    audit, manifest = directory / "local-audit.json", directory / "trusted.json"
    source = {"path": "scopes/chunk-0000.json", "sha256": "7" * 64}
    token_observation = dict(ClientId=APP, ResourceId=RESOURCE, ObservedAt="2026-10-05T08:00:00Z",
                             Scopes=["Observed.Read"], Evidence="AnonymousTenantTokenObservation",
                             SignatureValidated=False, SourcePath=source["path"])
    consent = {"status": "observed", "observations": [{
        "ObservedAt": "2026-10-04T08:00:00Z", "Activity": "Add delegated permission grant",
        "ScopesBefore": [], "ScopesAfter": ["Consent.Read"], "AddedScopes": ["Consent.Read"], "RemovedScopes": [],
        "source": {"kind": "operatorReviewedTenantGrantAudit", "sha256": "8" * 64},
    }]}
    metadata = {"Name": {"status": "observed", "claims": [{"value": "Fixture", "source": {}}]}}
    audit_report = {"format": "TokenForgeObservedClientAudit", "schemaVersion": 1,
                    "catalog": {"commit": REVISION, "verifiedIds": sorted([APP, RESOURCE]),
                                "sources": [{"path": name, "sha256": digest(directory / name)}
                                            for name in CATALOG["FILES"]]},
                    "coverage": {"clients": 1, "pairs": 1, "observations": 1},
                    "disclaimer": json.loads(PUBLIC_FIXTURE.read_bytes())["Disclaimer"],
                    "scopeSources": [source],
                    "clients": [{"AppId": APP, "after": metadata, "catalogVerification": {}}],
                    "pairs": [{"AppId": APP, "ResourceId": RESOURCE,
                               "publishedPermissionClaims": [{"scopes": ["Claim.Read"], "source": {}}],
                               "tenantConsentEvidence": consent, "tokenScopeObservations": [token_observation]}]}

    def pin(report):
        write(audit, report)
        write(manifest, {"SchemaVersion": 3, "CatalogRevision": REVISION, "PrivateAuditSha256": digest(audit),
                         "Files": {name: digest(directory / name) for name in CATALOG["FILES"]}})

    def run(operation, *arguments, data="", with_manifest=True):
        options = ["--trusted-manifest", manifest] if with_manifest else []
        return subprocess.run([*command, "catalog", operation, "--snapshot", directory, "--revision", REVISION,
                               "--private-scope-audit", audit, *options, *arguments],
                              input=data, text=True, capture_output=True, timeout=15)

    pin(audit_report)
    query = ("--id", APP, "--resource", RESOURCE)
    result = json.loads(run("get", *query).stdout)
    assert result["SchemaVersion"] == 2
    evidence = result["Audit"]
    assert evidence["Metadata"] == metadata and evidence["TenantConsentEvidence"] == consent
    assert evidence["PublishedPermissionClaims"][0]["scopes"] == ["Claim.Read"]
    assert evidence["TokenScopeObservations"] == [token_observation]
    assert evidence["ScopeSourceSha256"] == {source["path"]: source["sha256"]}
    handshake = (request("initialize", {"protocolVersion": "2025-11-25"}, id=1)
                 + request("notifications/initialized"))
    calls = request("tools/call", {"name": "get_scope_evidence", "arguments": {
        "appId": APP, "resourceId": RESOURCE,
    }}, id=2)
    reply = run("mcp", data=handshake + calls)
    assert reply.returncode == 0 and not reply.stderr, reply
    payload = json.loads(reply.stdout.splitlines()[1])["result"]
    assert payload["structuredContent"] == result == json.loads(payload["content"][0]["text"])
    miss = json.loads(run("get", "--id", APP, "--resource", OTHER).stdout)["Audit"]
    assert miss["Metadata"] == metadata and miss["TenantConsentEvidence"] is None
    assert run("get", *query, with_manifest=False).returncode == 1
    audit.write_bytes(audit.read_bytes() + b" ")
    assert run("check").returncode == 1
    assert run("mcp", data=handshake + calls).stdout == ""
    bad_catalog = {**audit_report["catalog"], "sources": []}
    pin({**audit_report, "catalog": bad_catalog})
    assert run("check").returncode == 1
    token_observation["ResourceId"] = OTHER
    pin(audit_report)
    assert run("get", *query).returncode == 1
    assert run("mcp", data=handshake + calls).stdout == ""


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python3 tests/PublishedCatalogScopeEvidence.test.py <tokenforge command...>")
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory), sys.argv[1:])
    with tempfile.TemporaryDirectory() as directory:
        check_private_audit(Path(directory), sys.argv[1:])
    print("Pinned public scope evidence CLI and MCP checks passed")
