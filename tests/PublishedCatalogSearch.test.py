"""A1 acceptance against the pinned Git blobs and an isolated synthetic snapshot."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PIN = "ec3d72d75241c69bb9ca46528b32a1e7fd2a0b62"
FILES = {
    "applications.json": ("TokenForgeApplicationMetadata", 2),
    "applications.non-verified.json": ("TokenForgeNonVerifiedApplications", 1),
    "applications.verified-evidence.json": ("TokenForgeVerifiedApplicationEvidence", 1),
}
APP = "12345678-0000-0000-0000-000000000001"
RESOURCE = "12345678-0000-0000-0000-000000000002"
OTHER = "12345678-0000-0000-0000-000000000003"


def run(snapshot, operation, *options, revision=PIN):
    return subprocess.check_output([
        *sys.argv[1:], "catalog", operation, "--snapshot", str(snapshot),
        "--revision", revision, *options,
    ])


def search(snapshot, *options):
    return json.loads(run(snapshot, "search", *options))


def fixture(snapshot, *claim_grants, owner_outside=True):
    claims = [
        {"SourceName": f"fixture-{i}", "Name": f"Sample {i}", "Grants": [
            {"ResourceId": resource, "Scopes": scopes} for resource, scopes in grants
        ]} for i, grants in enumerate(claim_grants)
    ]
    record = {
        "LastSeenAt": "2026-11-22T12:00:00Z",
        "Attributes": {"SourceClaims": claims,
                       "MetadataConflicts": [{"Field": "Name", "Values": ["Sample 0", "Sample 1"]}]},
    }
    evidence = {
        "EvidenceSource": "fixture exact lookup",
        "ObservedAtUtc": "2026-11-22",
    }
    if owner_outside is not ...:
        evidence["OwnerOutsideTargetTenant"] = owner_outside
    for (file, (kind, version)), applications in zip(FILES.items(), [
        {APP: {"AppId": APP, "Records": {"Discovery///": record}}},
        {},
        {APP: evidence},
    ]):
        (snapshot / file).write_text(json.dumps({
            "Format": kind, "SchemaVersion": version, "Applications": applications,
        }), encoding="utf-8")


def check_help(snapshot):
    def invoke(*args, input=None):
        return subprocess.run(
            [*sys.argv[1:], *args], input=input or "", text=True,
            capture_output=True, timeout=15,
        )

    def help_text(*args):
        result = invoke(*args)
        assert result.returncode == 0 and not result.stderr
        return result.stdout

    assert help_text() == help_text("help") == help_text("--help")
    assert "tokenforge catalog --help" in help_text("--help")
    catalog_help = help_text("catalog", "--help")
    assert catalog_help == help_text("help", "catalog")
    assert all(file in catalog_help for file in FILES)
    for operation in ("search", "get", "mcp"):
        assert f"catalog {operation} --help" in catalog_help
        usage = help_text("catalog", operation, "--help")
        assert usage == help_text("help", "catalog", operation)
        assert f"catalog {operation} --snapshot DIRECTORY --revision REVISION" in usage

    private = "synthetic-private-value"
    missing_snapshot = ("--snapshot", str(snapshot / private))
    options = (*missing_snapshot, "--revision", PIN)
    unrecognized = "Unrecognized option for this catalog command."
    invalid_revision = "--revision requires a full 40-character hexadecimal catalog revision."
    for args, expected in [
        (("search",), "--snapshot and --revision are required"),
        (("search", "--snapshot", "--help"), "Expected a non-blank option value"),
        (("get", *options), "catalog get requires --id"),
        (("get", *options, "--id", private), "require a GUID"),
        (("search", *options, "--tenancy-evidence", private), "Invalid --tenancy-evidence"),
        (("search", *options, "--revision", private), "may only be specified once"),
        (("search", "--typo"), unrecognized),
        (("search", *options, "--" + private, private), unrecognized),
        (("get", *options, "--name"), unrecognized),
        (("search", *missing_snapshot, "--revision", private), invalid_revision),
        (("mcp", *missing_snapshot, "--revision", private.ljust(40, "0")), invalid_revision),
        (("mcp", *options, "--authorized-client-id", private), "requires a non-empty GUID"),
        (("mcp", *options, "--" + private), "MCP accepts"),
        (("search", *options), "Operation failed; details suppressed"),
    ]:
        result = invoke("catalog", *args)
        assert result.returncode == 1 and not result.stdout
        assert private not in result.stderr
        error = json.loads(result.stderr)
        assert error["SchemaVersion"] == 1 and error["Succeeded"] is False
        assert error["Code"] == "OperationFailed" and expected in error["Message"]

    fixture(snapshot)
    options = ("--snapshot", str(snapshot), "--revision", PIN.upper())
    result = invoke("catalog", "get", *options, "--id", APP)
    assert result.returncode == 0 and not result.stderr
    detail = json.loads(result.stdout)
    assert detail["Applications"][0]["AppId"] == APP and detail["CatalogRevision"] == PIN
    initialize = {
        "jsonrpc": "2.0", "method": "initialize", "id": 1,
        "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                   "clientInfo": {"name": "test", "version": "1"}},
    }
    result = invoke("catalog", "mcp", *options, input=json.dumps(initialize) + "\n")
    assert result.returncode == 0 and not result.stderr
    response = json.loads(result.stdout)
    assert response["id"] == 1 and response["result"]["protocolVersion"] == "2025-11-25"
    print("CLI help, redacted JSON argument errors, synthetic lookup and MCP startup passed.")


def check():
    git_env = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
    with tempfile.TemporaryDirectory() as directory:
        snapshot = Path(directory)
        for file in FILES:
            data = subprocess.check_output(
                ["git", "--no-replace-objects", "show", f"{PIN}:{file}"], env=git_env)
            (snapshot / file).write_bytes(data)

        expected = json.loads((snapshot / "applications.verified-evidence.json").read_bytes())["Applications"]
        non_verified_ids = json.loads((snapshot / "applications.non-verified.json").read_bytes())["Applications"]
        for count, options in [(2066, []), (5500, ["--include-non-verified"])]:
            raw = run(snapshot, "search", *options)
            result = json.loads(raw)
            assert raw == run(snapshot, "search", *options)
            assert result == json.loads(json.dumps(result))
            results = result["Applications"]
            ids = [row["AppId"] for row in results]
            assert result["CatalogRevision"] == PIN
            assert result["Count"] == len(ids) == len(set(ids)) == count
            assert ids == sorted(ids)
            verified = [row for row in results if row["Partition"] == "Verified"]
            assert {row["AppId"]: row["VerificationEvidence"] for row in verified} == expected
            other = {row["AppId"] for row in results if row["Partition"] == "NonVerified"}
            assert other == (set(non_verified_ids) if options else set())
            assert all(row["VerificationEvidence"]["OwnerOutsideTargetTenant"] is True
                       and row["VerificationEvidence"]["ObservedAtUtc"]
                       and row["VerificationEvidence"]["EvidenceSource"]
                       and "SignInAudience" in row["UnknownFields"] for row in verified)

        verified_id = "00000001-0000-0000-c000-000000000000"
        detail = json.loads(run(snapshot, "get", "--id", verified_id.upper()))
        assert detail == search(snapshot, "--id", verified_id)
        assert detail["Count"] == 1
        non_verified = "00000000-0000-0000-0000-000000000001"
        assert json.loads(run(snapshot, "get", "--id", non_verified))["Count"] == 0
        detail = json.loads(run(snapshot, "get", "--id", non_verified, "--include-non-verified"))
        assert detail["Applications"][0]["Partition"] == "NonVerified"
        assert detail["Applications"][0]["VerificationEvidence"]["Result"] == "ExplicitAppRejection"
        assert search(snapshot, "--include-non-verified", "--tenancy-evidence", "unknown")["Count"] == 3434
        assert search(snapshot, "--tenancy-evidence", "owner-outside-target-tenant")["Count"] == 2066

        negative_tenancy = ["--tenancy-evidence", "owner-not-outside-target-tenant"]
        assert search(snapshot, "--include-non-verified", *negative_tenancy)["Count"] == 0

        fixture(snapshot, owner_outside=False)
        negative, = search(snapshot, *negative_tenancy)["Applications"]
        assert negative["VerificationEvidence"]["OwnerOutsideTargetTenant"] is False
        assert negative["UnknownFields"] == ["SignInAudience"]
        assert search(snapshot, "--tenancy-evidence", "owner-outside-target-tenant")["Count"] == 0
        assert search(snapshot, "--tenancy-evidence", "unknown")["Count"] == 0

        for unknown_value in (None, ...):
            fixture(snapshot, owner_outside=unknown_value)
            unknown, = search(snapshot, "--tenancy-evidence", "unknown")["Applications"]
            assert "OwnerOutsideTargetTenant" in unknown["UnknownFields"]
            assert search(snapshot, *negative_tenancy)["Count"] == 0

        filters = ["--resource", RESOURCE, "--scope", "Read", "--scope", "Write"]
        fixture(snapshot, [(RESOURCE, ["Read"])], [(RESOURCE, ["Write"])])
        assert search(snapshot, *filters)["Count"] == 0  # Two claims, same resource.
        fixture(snapshot, [(RESOURCE, ["Read"]), (RESOURCE, ["Write"])])
        assert search(snapshot, *filters)["Count"] == 0  # Two rows, same claim and resource.
        fixture(snapshot, [(RESOURCE, ["Read"]), (OTHER, ["Write"])])
        assert search(snapshot, "--scope", "Read", "--scope", "Write")["Count"] == 0
        assert search(snapshot, *filters)["Count"] == 0

        fixture(snapshot, [(RESOURCE, ["Read", "Write"]), (OTHER, ["Read"])], [(RESOURCE, ["Read"])])
        result = search(snapshot, *filters, "--name", "sAMPLE 0",
                        "--tenancy-evidence", "owner-outside-target-tenant")
        assert result["Count"] == 1
        row = result["Applications"][0]
        assert row["VerificationEvidence"]["EvidenceSource"] == "fixture exact lookup"
        assert row["VerificationEvidence"]["ObservedAtUtc"] == "2026-11-22"
        assert "SignInAudience" in row["UnknownFields"]
        metadata, = row["MatchingEvidence"]
        assert metadata["ObservedAtUtc"] == "2026-11-22T12:00:00Z"
        assert metadata["MetadataConflicts"] == [{"Field": "Name", "Values": ["Sample 0", "Sample 1"]}]
        claim, = metadata["Claims"]
        assert claim["Source"] == "fixture-0"
        assert claim["MatchingGrants"] == [{"ResourceId": RESOURCE, "Scopes": ["Read", "Write"]}]
        assert search(snapshot, *filters, "--name", "Sample 1")["Count"] == 0
        assert search(snapshot, "--scope", "read")["Count"] == 0
        assert search(snapshot, "--name", "no such name")["Applications"] == []
        assert search(snapshot, "--id", OTHER)["Count"] == 0
        assert search(snapshot, "--tenancy-evidence", "unknown")["Count"] == 0
    print("A1 passed: 2066 verified, 5500 total, 3434 unknown tenancy; exact detail, provenance, "
          "explicit false vs. missing/null tenancy, byte-stable JSON round-trip, audience, "
          "conflicts, no-match and scope isolation.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check_help(Path(directory))
    check()
