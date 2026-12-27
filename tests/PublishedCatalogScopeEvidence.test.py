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


def check_schema(valid, invalid):
    # PowerShell 7.6.7 disables external references by default. Bundle only
    # the checked-in sibling and keep the constraints alongside its $ref.
    schema_dir = Path(__file__).resolve().parents[1] / "docs/schemas"
    schema = json.loads((schema_dir / "catalog-scope-evidence.schema.json").read_bytes())
    claims = schema["properties"]["PublishedClaims"]
    assert claims["$ref"] == "catalog-result.schema.json"
    schema["$defs"]["catalogResult"] = json.loads((schema_dir / "catalog-result.schema.json").read_bytes())
    claims["$ref"] = "#/$defs/catalogResult"
    script = """
        $ErrorActionPreference = 'Stop'
        $schema = [Console]::ReadLine()
        while ($null -ne ($line = [Console]::ReadLine())) {
            Test-Json -Json $line -Schema $schema -ErrorAction SilentlyContinue
        }
        # The final deliberately invalid row would otherwise set the process exit status.
        exit 0
    """
    data = "".join(json.dumps(row) + "\n" for row in [schema, *valid, *invalid])
    process = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", script],
                             cwd=schema_dir, input=data, capture_output=True, text=True, timeout=30)
    assert process.returncode == 0 and not process.stderr, process
    assert process.stdout.splitlines() == ["True"] * len(valid) + ["False"] * len(invalid), process.stdout
    print(f"Scope schema v{valid[0]['SchemaVersion']} accepted {len(valid)} results and rejected {len(invalid)} mutations")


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


def check_batch(run, pairs, *options):
    arguments = [value for app, resource in pairs for value in ("--pair", f"{app}/{resource}")]
    process = run("get-scope-many", *arguments, *options)
    assert process.returncode == 0 and not process.stderr, process
    data = json.loads(process.stdout)
    assert data == {"SchemaVersion": 1, "CatalogRevision": REVISION, "Results": [
        {"AppId": app.lower(), "ResourceId": resource.lower(),
         "Result": json.loads(run("get", "--id", app, "--resource", resource, *options).stdout)}
        for app, resource in pairs
    ]}, data
    return arguments, data


def check_mcp_scope_batch(run, pairs, expected, *server_options, include_non_verified=False):
    def call(arguments, id):
        return request("tools/call", {"name": "get_scope_evidence_batch", "arguments": arguments}, id=id)

    requested = [{"appId": app, "resourceId": resource} for app, resource in pairs]
    expected = {**expected, "Results": [row["Result"] for row in expected["Results"]]}
    for version, mode in (("2025-11-25", ()), ("2025-06-18", ("--structured-catalog-results",)),
                          ("2025-03-26", ("--structured-catalog-results",))):
        messages = (request("initialize", {"protocolVersion": version}, id=1)
                    + request("notifications/initialized") + request("tools/list", id=2)
                    + call({"pairs": requested, "includeNonVerified": include_non_verified}, 3))
        invalid = [[], requested * 26, [None], [{"appId": APP}], [{"appId": APP, "resourceId": RESOURCE, "extra": True}],
                   [{"appId": APP, "resourceId": "00000000-0000-0000-0000-000000000000"}]]
        messages += "".join(call({"pairs": value}, index) for index, value in enumerate(invalid, start=4))
        messages += request("ping", id=10)
        process = run("mcp", "--batch-catalog-lookups", *server_options, *mode, data=messages)
        assert process.returncode == 0 and not process.stderr, process
        frames = {row["id"]: row for row in map(json.loads, process.stdout.splitlines())}
        tools = frames[2]["result"]["tools"]
        schema = next(tool["inputSchema"] for tool in tools if tool["name"] == "get_scope_evidence_batch")
        assert schema["properties"]["pairs"]["maxItems"] == 25
        result = frames[3]["result"]
        if mode and version != "2025-03-26":
            assert result == {"content": [], "structuredContent": expected}, result
        else:
            assert json.loads(result["content"][0]["text"]) == expected
            if version == "2025-03-26":
                assert "structuredContent" not in result
            else:
                assert result["structuredContent"] == expected
        assert all(frames[index]["error"]["code"] == -32602 for index in range(4, 10)), frames
        assert frames[10]["result"] == {}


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
    pairs = [(OTHER, RESOURCE), (APP, RESOURCE), (APP, OTHER), (APP.upper(), RESOURCE.upper()),
             (RESOURCE, RESOURCE)]
    batch_args, _ = check_batch(run, pairs)
    check_batch(run, pairs, "--include-non-verified", "--evidence-summary")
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
    assert "EvidenceSummary" not in result
    summarized = json.loads(run("get", *exact, "--evidence-summary").stdout)
    assert summarized["EvidenceSummary"] == {
        "SnapshotTrust": "manifestVerified", "LookupStatus": "matched",
        "TokenScopeStatus": "observed", "TenantConsentStatus": "consentEvidenceNotSupplied",
    }
    summarized_mcp = run("mcp", "--evidence-summary", data=handshake + calls)
    assert json.loads(summarized_mcp.stdout.splitlines()[2])["result"]["structuredContent"] == summarized
    miss = json.loads(run("get", "--id", OTHER, "--resource", OTHER, "--evidence-summary").stdout)
    assert miss["EvidenceSummary"]["TokenScopeStatus"] == "noMatchInSuppliedExport"
    check_schema([result, only_observed, nonverified_match, missing, summarized, miss], [
        dict(result, SchemaVersion=2), dict(result, Audit={}), dict(result, PublicScopeExportSha256=None),
        dict(result, AnonymousObservations=[dict(observations[0], SignatureValidated=True)]),
        dict(result, AnonymousObservations=[dict(observations[0], SourcePath="private")]),
        dict(result, PublishedClaims=dict(result["PublishedClaims"], Count=2)),
        # Only the sibling schema constrains the nested revision.
        dict(result, PublishedClaims=dict(result["PublishedClaims"], CatalogRevision="invalid")),
        dict(result, PublishedClaims=dict(result["PublishedClaims"], Applications=[{"MatchingEvidence": []}])),
        dict(result, EvidenceSummary=dict(summarized["EvidenceSummary"], TenantConsentStatus="observed")),
    ])
    plain = json.loads(run("get", "--id", APP, "--evidence-summary", with_export=False).stdout)
    assert plain["EvidenceSummary"]["SnapshotTrust"] == "callerLabelled"
    structured_only = run("mcp", "--structured-catalog-results", data=handshake + calls)
    assert structured_only.returncode == 0 and not structured_only.stderr
    structured_lines = structured_only.stdout.splitlines()
    assert json.loads(structured_lines[2])["result"] == {"content": [], "structuredContent": result}
    assert structured_lines[:2] == enabled_lines[:2] and structured_lines[3] == enabled_lines[3]
    assert json.loads(default_lines[2])["error"]["message"] == "Unknown catalog tool."
    assert json.loads(enabled_lines[3])["error"]["code"] == -32602
    assert enabled_lines[4] == default_lines[4]
    _, expected = check_batch(run, pairs, "--include-non-verified", "--evidence-summary")
    check_mcp_scope_batch(run, pairs, expected, "--evidence-summary", include_non_verified=True)
    scope_call = call("get_scope_evidence_batch", {"pairs": [arguments]}, 3)
    for flags, with_export in (((), True), (("--batch-catalog-lookups",), False)):
        disabled = run("mcp", *flags, with_export=with_export, data=handshake + scope_call)
        frames = list(map(json.loads, disabled.stdout.splitlines()))
        assert "get_scope_evidence_batch" not in {tool["name"] for tool in frames[1]["result"]["tools"]}
        assert frames[2]["error"]["code"] == -32602

    # A scope result can already use the standalone depth budget.
    evidence_path = directory / "applications.verified-evidence.json"
    original = json.loads(evidence_path.read_bytes())
    verification = original["Applications"][APP]
    deep = "leaf"
    for _ in range(59):
        deep = [deep]
    verification["Extra"] = deep
    write(evidence_path, original)
    receipt["Files"][evidence_path.name] = digest(evidence_path)
    write(manifest, receipt)
    _, deep_expected = check_batch(run, [(APP, RESOURCE)])
    check_mcp_scope_batch(run, [(APP, RESOURCE)], deep_expected)

    verification["Extra"] = "x" * 220_000
    write(evidence_path, original)
    receipt["Files"][evidence_path.name] = digest(evidence_path)
    write(manifest, receipt)
    oversized = run("mcp", "--batch-catalog-lookups", "--structured-catalog-results", data=handshake
                    + call("get_scope_evidence_batch", {"pairs": [arguments] * 25}, 3)
                    + request("ping", id=4))
    frames = list(map(json.loads, oversized.stdout.splitlines()))
    assert "4 MiB" in frames[2]["error"]["message"] and frames[3]["result"] == {}, frames
    del verification["Extra"]
    write(evidence_path, original)
    receipt["Files"][evidence_path.name] = digest(evidence_path)
    write(manifest, receipt)

    def rejected(process):
        assert process.returncode == 1 and not process.stdout, process
        assert json.loads(process.stderr)["Code"] == "OperationFailed"
        assert str(directory) not in process.stderr and "synthetic-private" not in process.stderr

    rejected(run("get", *exact, with_export=False))
    rejected(run("get-scope-many", *batch_args, with_export=False))
    rejected(run("get-scope-many", *batch_args, "--private-scope-audit", export))
    rejected(run("get-scope-many", *batch_args, revision="f" * 40))
    rejected(run("get-scope-many"))
    for value in (f"{APP}:{RESOURCE}", f"{APP}/{RESOURCE}/", f"{APP}/00000000-0000-0000-0000-000000000000"):
        rejected(run("get-scope-many", "--pair", value))
    rejected(run("get-scope-many", *(batch_args[:2] * 26)))
    rejected(run("get", "--id", APP))
    invalid_option = run("mcp", "--id", APP, data=handshake)
    rejected(invalid_option)
    assert "--public-scope-export" in json.loads(invalid_option.stderr)["Message"], invalid_option
    assert "--structured-catalog-results" in json.loads(invalid_option.stderr)["Message"], invalid_option
    rejected(run("mcp", revision="f" * 40, data=handshake))
    export.write_bytes(export.read_bytes() + b" ")
    rejected(run("get", *exact))
    rejected(run("get-scope-many", *batch_args))
    mcp_error = run("mcp", data=handshake)
    check_error = run("check")
    rejected(mcp_error)
    rejected(check_error)
    assert mcp_error.stderr == check_error.stderr
    diagnostic = json.loads(check_error.stderr)
    assert diagnostic["Reason"] == "InvalidCatalogInput"
    assert diagnostic["Message"] == ("The public scope export digest does not match the trusted manifest. "
                                     "Restore the pinned export or correct --public-scope-export.")

    # Even a matching hash cannot admit invalid observations, including unrelated rows.
    for invalid in (dict(row, TenantFingerprint="synthetic-private"),
                    dict(row, SignatureValidated=True),
                    dict(row, ClientId=OTHER, Scopes=[]),
                    dict(row, Scopes=["Read", "Write", "Read"]),
                    dict(row, ClientId=OTHER, ObservedAt="2026-10-05T08:00:00")):
        write(export, dict(public, Observations=[row, invalid]))
        write(manifest, dict(receipt, PublicScopeExportSha256=digest(export)))
        rejected(run("get", *exact))
        rejected(run("get-scope-many", *batch_args))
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


def check_audit_row_limits(report, pin_bytes, run):
    """Exercise both client and pair arrays at the index cap and just beyond it."""
    client = dict(AppId=APP, after={}, catalogVerification={})
    pair = dict(report["pairs"][0], publishedPermissionClaims=[],
                tenantConsentEvidence=dict(status="unknown", observations=[]))
    header = {k: v for k, v in report.items() if k not in ("clients", "pairs")}
    for count in (65_536, 65_537):
        ids = [APP] + [f"abcd0000-0000-0000-0000-{i:012x}" for i in range(1, count)]
        header["catalog"] = dict(report["catalog"], verifiedIds=[*ids, RESOURCE])
        header["coverage"] = dict(clients=count, pairs=count, observations=count)
        # Expand compact row templates without building a second large object graph.
        raw = bytearray(json.dumps(header)[:-1].encode())
        for name, row in (("clients", client), ("pairs", pair)):
            raw.extend(f',"{name}":['.encode())
            template = json.dumps(row, separators=(",", ":")).encode()
            for index, app_id in enumerate(ids):
                if index:
                    raw.extend(b",")
                raw.extend(template.replace(APP.encode(), app_id.encode()))
            raw.extend(b"]")
        raw.extend(b"}")
        pin_bytes(raw)
        last = run("get", "--id", ids[-1], "--resource", RESOURCE)
        assert last.returncode == 0, last
        assert json.loads(last.stdout)["Audit"]["TokenScopeObservations"][0]["ClientId"] == ids[-1]

        # A lookup of the first pair must still reject a bad source in the last pair.
        source = report["scopeSources"][0]["path"].encode()
        raw[raw.rindex(source)] = ord("!")
        pin_bytes(raw)
        invalid = run("get", "--id", APP, "--resource", RESOURCE)
        assert invalid.returncode == 1 and not invalid.stdout, invalid
        assert json.loads(invalid.stderr)["Code"] == "OperationFailed"


def check_private_audit(directory, command):
    CATALOG["fixture"](directory, [(RESOURCE, ["Claim.Read"])])
    audit, manifest = directory / "local-audit.json", directory / "trusted.json"
    source = {"path": "scopes/chunk-0000.json", "sha256": "7" * 64}
    token_observation = dict(ClientId=APP, ResourceId=RESOURCE, ObservedAt="2026-10-05T08:00:00Z",
                             Scopes=["Observed.read", "Observed.Read"], Evidence="AnonymousTenantTokenObservation",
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

    def pin_bytes(data):
        audit.write_bytes(data)
        write(manifest, {"SchemaVersion": 3, "CatalogRevision": REVISION, "PrivateAuditSha256": digest(audit),
                         "Files": {name: digest(directory / name) for name in CATALOG["FILES"]}})

    def pin(report):
        pin_bytes(json.dumps(report).encode())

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
    pairs = [(APP, OTHER), (RESOURCE, RESOURCE), (APP, RESOURCE), (APP, RESOURCE)]
    batch_args, expected = check_batch(run, pairs, "--evidence-summary")
    summarized = [row["Result"] for row in expected["Results"]]
    original = consent["observations"][0]

    def with_grant(**changes):
        updated = dict(consent, observations=[dict(original, **changes)])
        return dict(result, Audit=dict(evidence, TenantConsentEvidence=updated))

    partial = with_grant(ScopesBefore=None, AddedScopes=None, RemovedScopes=None)
    check_schema([result, *summarized[:3], partial], [
        with_grant(ScopesBefore=None), with_grant(ScopesAfter=None),
        with_grant(AddedScopes=None), with_grant(RemovedScopes=None),
        dict(result, PublicScopeExportSha256="a" * 64), dict(result, Audit=None),
        dict(result, Audit=dict(evidence, TokenScopeObservations=result["AnonymousObservations"])),
        dict(result, Audit=dict(evidence, ScopeSourceSha256={"path": "bad"})),
        dict(result, Audit=dict(evidence, TenantConsentEvidence=dict(consent, status="unknown"))),
        dict(result, EvidenceSummary=dict(summarized[2]["EvidenceSummary"], TokenScopeStatus="noMatchInSuppliedExport")),
    ])
    check_mcp_scope_batch(run, pairs, expected, "--evidence-summary")

    capture = original["source"]
    normalized = dict(original, ObservedAt="2026-10-04T08:00:00.0000000Z")
    v2 = dict(audit_report, schemaVersion=2, additionalSources=[capture],
              coverage=dict(audit_report["coverage"], grantOnlyPairs=0))

    # Put pairs before clients, version and sources. A filtered lookup must still
    # validate the second client and its grant-only pair after finding a match.
    grant = dict(consent, observations=[normalized])
    selected = dict(v2["pairs"][0], tenantConsentEvidence=grant)
    other_pair = dict(selected, AppId=RESOURCE, tokenScopeObservations=[],
                      publishedPermissionClaims=[{"scopes": ["Other.Read"], "source": {}}])
    other_client = dict(v2["clients"][0], AppId=RESOURCE, after={"extra": [{"key": 1}]})
    report = dict(v2, pairs=[selected, other_pair], clients=[*v2["clients"], other_client],
                  coverage=dict(clients=2, pairs=2, observations=1, grantOnlyPairs=1))
    ordered = {"pairs": report["pairs"], **report}
    raw = json.dumps(ordered, indent=2).encode().replace(b'"pairs"', br'"p\u0061irs"', 1)
    pin_bytes(b"\xef\xbb\xbf" + raw + b" \t\r\n")
    requested = [(APP, RESOURCE), (RESOURCE, RESOURCE), (APP, RESOURCE)]
    _, batch = check_batch(run, requested)
    assert batch["Results"][0]["Result"]["Audit"]["Sha256"] == digest(audit)
    assert batch["Results"][1]["Result"]["Audit"]["TokenScopeObservations"] == []
    check_mcp_scope_batch(run, requested, batch)

    def rejected_lookup():
        for args in (("get", *query), ("get-scope-many", "--pair", f"{APP}/{RESOURCE}"), ("check",), ("mcp",)):
            process = run(*args, data=handshake if args[0] == "mcp" else "")
            assert process.returncode == 1 and not process.stdout, process
            error = json.loads(process.stderr)
            assert error["Code"] == "OperationFailed"
            assert error["Message"] == "Check the published catalog, private scope audit and trusted version 3 manifest."
            if args[0] in ("check", "mcp"):
                assert error["Reason"] == "InvalidCatalogInput"

    # A literal replacement character is valid UTF-8, including in opaque metadata.
    replacement = raw.replace(b'"Fixture"', b'"\xef\xbf\xbd"')
    pin_bytes(replacement)
    valid = json.loads(run("get", *query).stdout)
    assert valid["Audit"]["Metadata"]["Name"]["claims"][0]["value"] == "\ufffd"
    reply = run("mcp", data=handshake + calls)
    assert reply.returncode == 0 and not reply.stderr, reply
    assert json.loads(reply.stdout.splitlines()[1])["result"]["structuredContent"] == valid

    # The bad byte in the unselected client must not mask a stale pin.
    bad_client = raw.replace(b'"key": 1', b'"key": "\xff"')
    audit.write_bytes(bad_client)
    error = json.loads(run("check").stderr)
    assert error["Message"] == "The private scope audit digest does not match the trusted manifest."

    # Pin malformed names and raw values separately, including the unselected pair.
    for invalid in (raw.replace(b'"key": 1', b'"\xff": 1'), raw[:-1] + b', "\xff": 1}',
                    bad_client, raw.replace(b"Other.Read", b"Other.\xe2\x82"),
                    raw.replace(b'"Fixture"', b'"\\n\xff"'), raw[:-1] + b', "unused": "\xc0\xaf"}'):
        pin_bytes(invalid)
        rejected_lookup()

    for invalid in (dict(report, clients=[*v2["clients"], dict(other_client, after=[])]),
                    dict(report, pairs=[selected, dict(other_pair, tenantConsentEvidence=consent)]),
                    dict(report, coverage=dict(report["coverage"], grantOnlyPairs=0)),
                    dict(report, pairs={}), dict(report, clients=None), dict(report, schemaVersion="2")):
        pin(invalid)
        rejected_lookup()

    for invalid in (raw[:-1] + br', "schema\u0056ersion": 2}',
                    raw.replace(b'"key": 1', br'"key": 1, "k\u0065y": 2'),
                    raw[:-1] + b', "unused": [{"a": 0, "a": 1}]}', raw + b" \t\r\n{}", raw[:-1]):
        pin_bytes(invalid)
        rejected_lookup()

    # The root counts toward the default depth, even for ignored values.
    for depth in (63, 64):
        pin_bytes(raw[:-1] + b', "extra": ' + b"[" * depth + b"]" * depth + b"}")
        assert run("check").returncode == (0 if depth == 63 else 1)

    audit.write_bytes(b"{")
    error = json.loads(run("check").stderr)
    assert error["Message"] == "The private scope audit digest does not match the trusted manifest."

    check_audit_row_limits(audit_report, pin_bytes, run)

    def check_grant(report, event, valid):
        pair = dict(report["pairs"][0], tenantConsentEvidence=dict(consent, observations=[event]))
        pin(dict(report, pairs=[pair]))
        process = run("get", *query)
        if valid:
            assert process.returncode == 0, process
            assert json.loads(process.stdout)["Audit"]["TenantConsentEvidence"]["observations"] == [event]
        else:
            assert process.returncode == 1 and not process.stdout, (report["schemaVersion"], event)
            assert json.loads(process.stderr)["Code"] == "OperationFailed"

    for report in (audit_report, v2):
        check_grant(report, normalized, True)
        check_grant(report, dict(normalized, ScopesBefore=None, AddedScopes=None, RemovedScopes=None), True)
        for change in ({"Activity": "other"}, {"ObservedAt": "2026-02-30T08:00:00.0000000Z"},
                       {"ObservedAt": "2026-10-04T08:00:00"}, {"AddedScopes": []},
                       {"RemovedScopes": ["Read"]}, {"ScopesBefore": None},
                       {"ScopesAfter": ["Consent.Read", "Consent.Read"]}, {"extra": True},
                       {"source": dict(capture, sha256="invalid")}):
            check_grant(report, dict(normalized, **change), False)

    # The historical whole-second v1 event has no report-level capture pins.
    check_grant(v2, original, False)
    check_grant(dict(v2, additionalSources=[]), normalized, False)
    multi = dict(normalized, sources=[capture])
    del multi["source"]
    check_grant(v2, multi, True)
    check_grant(v2, dict(multi, sources=[capture, capture]), False)
    for scopes in ([], ["Read", "Read"]):
        pair = dict(audit_report["pairs"][0], tokenScopeObservations=[dict(token_observation, Scopes=scopes)])
        pin(dict(audit_report, pairs=[pair]))
        assert run("check").returncode == 1

    pin(audit_report)
    assert run("get", *query, with_manifest=False).returncode == 1
    audit.write_bytes(audit.read_bytes() + b" ")
    batch = run("get-scope-many", *batch_args)
    assert batch.returncode == 1 and not batch.stdout
    assert run("check").returncode == 1
    assert run("mcp", data=handshake + calls).stdout == ""
    bad_catalog = {**audit_report["catalog"], "sources": []}
    pin({**audit_report, "catalog": bad_catalog})
    assert run("check").returncode == 1
    token_observation["ResourceId"] = OTHER
    pin(audit_report)
    unrelated = run("get-scope-many", "--pair", f"{RESOURCE}/{OTHER}")
    assert unrelated.returncode == 1 and not unrelated.stdout
    assert run("get", *query).returncode == 1
    assert run("mcp", data=handshake + calls).stdout == ""


def check_freshness_pilot(directory, command):
    """Rehearse approved intake with fictional rows through the real commands."""
    CATALOG["fixture"](directory, [(RESOURCE, ["Declared.Read"])])
    app_file, evidence_file = (directory / file for file in ("applications.json", "applications.verified-evidence.json"))
    snapshot, verification = (json.loads(file.read_bytes()) for file in (app_file, evidence_file))
    application = snapshot["Applications"][APP]
    application["Records"]["Discovery///"]["Attributes"]["SourceClaims"][0].update(
        Location="https://example.invalid/source", Evidence="SyntheticDeclaration")
    snapshot["Applications"][RESOURCE] = {**application, "AppId": RESOURCE}
    verification["Applications"][RESOURCE] = verification["Applications"][APP]
    write(app_file, snapshot)
    write(evidence_file, verification)
    scope_path = directory / "scopes/chunk-0000.json"
    scope_path.parent.mkdir()
    public = json.loads(PUBLIC_FIXTURE.read_bytes())
    public["Observations"] = [dict(ClientId=APP, ResourceId=RESOURCE, ObservedAt="2026-10-05T08:00:00Z",
                                  Scopes=["Observed.Read"], Evidence="AnonymousTenantTokenObservation",
                                  SignatureValidated=False)]
    write(scope_path, public)

    def git(*arguments):
        return subprocess.check_output(["git", "-C", directory, *arguments], timeout=15).decode().strip()

    git("init", "-q")
    git("add", "--", *CATALOG["FILES"], "scopes")
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Synthetic pilot")
    revision = git("rev-parse", "HEAD")
    scripts = Path(__file__).resolve().parents[1] / "scripts"

    value = "AzureADMultipleOrgs"
    capture = directory / "historical-capture.json"
    review = directory / "historical-review.json"
    write(capture, {"appId": APP, "signInAudience": value})
    source = {"kind": "publicDirectoryReadback", "file": capture.name, "sha256": digest(capture),
              "evidenceDate": "2020-02-24", "evidenceDateKind": "publication",
              "url": "https://example.invalid/historical-capture"}
    write(review, {"format": "TokenForgeReviewedConfigurationEvidence", "schemaVersion": 1,
                   "catalogCommit": revision, "sources": [source], "claims": [
                       {"appId": APP, "field": "SignInAudience", "value": value,
                        "locator": "signInAudience", "sourceSha256": source["sha256"]},
                   ]})

    def audit(name, *arguments):
        path = directory / (name + ".json")
        path.write_bytes(subprocess.check_output([
            sys.executable, "-B", scripts / "Measure-TokenForgeObservedClientAudit.py", "--catalog-repo", directory,
            "--catalog-commit", revision, "--reviewed-configuration", review,
            "--reviewed-configuration-sha256", digest(review), *arguments,
        ], timeout=15))
        return path

    before = audit("baseline")
    readback = directory / "readback.json"
    write(readback, {"format": "TokenForgeApprovedConfigurationReadback", "schemaVersion": 1,
                     "catalogCommit": revision, "records": [{"appId": APP, "observedOn": "2026-12-03",
                         "recordKind": "applicationRegistration", "signInAudience": value,
                         "identifierUris": [f"api://{APP}"]}]})
    grant = directory / "consent.json"
    write(grant, {"Format": "TokenForgeGrantConsentAuditInput", "SchemaVersion": 2, "Events": [{
        "Activity": "Add delegated permission grant", "ObservedAt": "2026-12-03T00:00:00Z", "Result": "success",
        "ClientAppId": APP, "ResourceAppId": RESOURCE, "GrantId": None,
        "ScopesBefore": [], "ScopesAfter": ["Consent.Read"],
    }]})
    current = audit("current", "--approved-configuration-readback", readback,
                    "--approved-configuration-readback-sha256", digest(readback),
                    "--approved-grant-audit", grant)
    comparison = json.loads(subprocess.check_output([
        sys.executable, "-B", scripts / "Compare-TokenForgeObservedClientAudits.py", "--baseline", before,
        "--baseline-sha256", digest(before), "--current", current, "--current-sha256", digest(current),
    ], timeout=15))
    assert comparison["configurationCoverage"]["SignInAudience"]["newerDatedEvidence"] == 1
    assert comparison["configurationCoverage"]["SignInAudience"]["observationDateAdvanced"] == 1
    delta, = comparison["configurationChanges"]["SignInAudience"]
    assert delta["baselineLatestObservationDate"] is None
    assert delta["baselineLatestPublicationDate"] == "2020-02-24"
    assert delta["currentLatestObservationDate"] == "2026-12-03"
    assert comparison["pairEvidenceChanges"]["tenantConsentEvidence"] == [
        {"appId": APP, "resourceId": RESOURCE, "addedRows": 1, "removedRows": 0}]
    assert comparison["pairEvidenceChanges"]["tokenScopeObservations"] == []

    manifest = directory / "trusted.json"
    write(manifest, {"SchemaVersion": 3, "CatalogRevision": revision, "PrivateAuditSha256": digest(current),
                     "Files": {name: digest(directory / name) for name in CATALOG["FILES"]}})
    options = ["--snapshot", directory, "--revision", revision, "--trusted-manifest", manifest,
               "--private-scope-audit", current, "--evidence-summary"]
    cli = json.loads(subprocess.check_output([*command, "catalog", "get", *options,
                                              "--id", APP, "--resource", RESOURCE], timeout=15))
    metadata = cli["Audit"]["Metadata"]
    assert sorted(claim["source"]["evidenceDate"] for claim in metadata["SignInAudience"]["claims"]) == [
        "2020-02-24", "2026-12-03"]
    assert metadata["IdentifierUris"]["claims"][0]["value"] == [f"api://{APP}"]
    assert cli["Audit"]["TenantConsentEvidence"]["observations"][0]["ScopesAfter"] == ["Consent.Read"]
    assert cli["EvidenceSummary"]["TenantConsentStatus"] == "observed"
    assert cli["Audit"]["PublishedPermissionClaims"][0]["scopes"] == ["Declared.Read"]
    assert cli["Audit"]["TokenScopeObservations"][0]["Scopes"] == ["Observed.Read"]
    messages = (request("initialize", {"protocolVersion": "2025-11-25"}, id=1)
                + request("notifications/initialized")
                + request("tools/call", {"name": "get_scope_evidence", "arguments": {
                    "appId": APP, "resourceId": RESOURCE,
                }}, id=2))
    response = subprocess.check_output([*command, "catalog", "mcp", *options], input=messages, text=True, timeout=15)
    payload = json.loads(response.splitlines()[1])["result"]
    assert cli == payload["structuredContent"] == json.loads(payload["content"][0]["text"])


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python3 tests/PublishedCatalogScopeEvidence.test.py <tokenforge command...>")
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory), sys.argv[1:])
    with tempfile.TemporaryDirectory() as directory:
        check_private_audit(Path(directory), sys.argv[1:])
    with tempfile.TemporaryDirectory() as directory:
        check_freshness_pilot(Path(directory), sys.argv[1:])
    print("Pinned public scope evidence CLI and MCP checks passed")
