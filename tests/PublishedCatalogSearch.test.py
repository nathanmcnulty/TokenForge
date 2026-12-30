"""A1 acceptance against the pinned Git blobs and an isolated synthetic snapshot."""
from copy import deepcopy
import hashlib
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
SYNTHETIC_REVISION = "0123456789abcdef0123456789abcdef01234567"
SYNTHETIC_NON_VERIFIED = "abcdef00-0000-0000-0000-000000000004"
FILTER_OPTIONS = {"appId": "--id", "name": "--name", "resourceId": "--resource",
                  "tenancyEvidence": "--tenancy-evidence"}


def run_bounded(label, command, *, timeout=15, **options):
    try:
        return subprocess.run(command, timeout=timeout, **options)
    except subprocess.TimeoutExpired:
        # subprocess.run kills and reaps the child before raising.
        raise TimeoutError(f"{label} timed out after {timeout:g}s") from None


def run(snapshot, operation, *options, revision=PIN):
    return run_bounded(f"catalog {operation}", [
        *sys.argv[1:], "catalog", operation, "--snapshot", str(snapshot),
        "--revision", revision, *options,
    ], stdout=subprocess.PIPE, check=True).stdout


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


def cli(command, operation, arguments, *, timeout=15):
    options = []
    for key, value in arguments.items():
        if key == "scopes":
            for scope in value:
                options.extend(["--scope", scope])
        elif key == "includeNonVerified":
            if value:
                options.append("--include-non-verified")
        else:
            options.extend([FILTER_OPTIONS[key], value])
    result = run_bounded(f"catalog {operation}", command(operation) + options, timeout=timeout,
                         stdout=subprocess.PIPE, check=True)
    return json.loads(result.stdout)


def contract_fixture(snapshot):
    """Write one snapshot and return explicit CLI/MCP expectations."""
    positive, negative, unknown, absent = [
        f"abcdef00-0000-0000-0000-{index:012d}" for index in (1, 2, 3, 5)
    ]
    non_verified = SYNTHETIC_NON_VERIFIED
    same_row = {"ResourceId": f" \t{RESOURCE}\r\n", "Scopes": ["Read", "Write"]}
    read = {"ResourceId": RESOURCE, "Scopes": ["Read"]}
    write = {"ResourceId": RESOURCE, "Scopes": ["Write"]}
    conflicts = [{"Field": "Name", "Values": ["Synthetic App", "Alternate Name"]}]
    observed = "2026-11-22T12:00:00Z"

    def application(app_id, *grant_groups):
        claims = [{"SourceName": f"synthetic-source-{index}", "Name": conflicts[0]["Values"][index],
                   "Grants": grants} for index, grants in enumerate(grant_groups)]
        return {"AppId": app_id, "Records": {"Discovery///": {
            "LastSeenAt": observed, "Attributes": {"SourceClaims": claims, "MetadataConflicts": conflicts},
        }}}

    observation = {"EvidenceSource": "synthetic exact lookup", "ObservedAtUtc": "2026-11-22"}
    for (file, (kind, version)), applications in zip(FILES.items(), [
        # Deliberately out of AppId order.
        {unknown: application(unknown), negative: application(negative, [read, write], [write]),
         positive: application(positive, [same_row, read], [read])},
        {non_verified: {"CatalogRecord": application(non_verified), "Disposition": "SyntheticRejection",
                        "Reason": "fixture only", "Evidence": {"Result": "SyntheticRejection",
                                                              "OwnerOutsideTargetTenant": None}}},
        {negative: dict(observation, OwnerOutsideTargetTenant=False), unknown: observation,
         positive: dict(observation, OwnerOutsideTargetTenant=True)},
    ]):
        (snapshot / file).write_text(json.dumps({
            "Format": kind, "SchemaVersion": version, "Applications": applications,
        }), encoding="utf-8")

    matching = {
        "AppId": positive, "Partition": "Verified",
        "VerificationEvidence": dict(observation, OwnerOutsideTargetTenant=True),
        "Disposition": None, "Reason": None, "UnknownFields": ["SignInAudience"],
        "MatchingEvidence": [{"Record": "Discovery///", "ObservedAtUtc": observed,
                              "MetadataConflicts": conflicts, "Claims": [{
                                  "Source": "synthetic-source-0",
                                  "Claim": {"SourceName": "synthetic-source-0", "Name": "Synthetic App"},
                                  "MatchingGrants": [same_row],
                              }]}],
    }

    return {
        "revision": SYNTHETIC_REVISION,
        "searches": [
            {"label": "verified default", "arguments": {}, "ids": [positive, negative, unknown]},
            {"label": "non-verified opt-in", "arguments": {"includeNonVerified": True},
             "ids": [positive, negative, unknown, non_verified]},
            {"label": "unknown tenancy", "arguments": {"includeNonVerified": True, "tenancyEvidence": "unknown"},
             "ids": [unknown, non_verified]},
            {"label": "explicit false tenancy", "arguments": {"tenancyEvidence": "owner-not-outside-target-tenant"},
             "ids": [negative]},
            {"label": "explicit true tenancy", "arguments": {"tenancyEvidence": "owner-outside-target-tenant"},
             "ids": [positive]},
            {"label": "same grant row", "arguments": {"resourceId": RESOURCE, "scopes": ["Read", "Write"]},
             "ids": [positive], "rows": [matching]},
            {"label": "name and scopes on different claims", "arguments": {
                "name": "Alternate Name", "resourceId": RESOURCE, "scopes": ["Read", "Write"]}, "ids": []},
        ],
        "details": [
            {"arguments": {"appId": positive.upper()}, "ids": [positive]},
            {"arguments": {"appId": non_verified}, "ids": []},
            {"arguments": {"appId": non_verified, "includeNonVerified": True}, "ids": [non_verified]},
            {"arguments": {"appId": absent}, "ids": []},
        ],
    }


def check_contract_result(result, case, revision):
    rows = result["Applications"]
    assert result["SchemaVersion"] == 1 and result["CatalogRevision"] == revision
    assert result["Count"] == len(case["ids"])
    assert [row["AppId"] for row in rows] == case["ids"], case
    if "rows" in case:
        assert rows == case["rows"], case
    for row in rows:
        evidence = row["VerificationEvidence"]
        owner_outside = evidence.get("OwnerOutsideTargetTenant")
        unknown = owner_outside is None
        assert row["UnknownFields"] == (["SignInAudience", "OwnerOutsideTargetTenant"] if unknown
                                        else ["SignInAudience"])
        tenancy = case["arguments"].get("tenancyEvidence")
        if tenancy is not None:
            assert owner_outside is {"unknown": None, "owner-not-outside-target-tenant": False,
                                     "owner-outside-target-tenant": True}[tenancy]
        if row["AppId"] == SYNTHETIC_NON_VERIFIED:
            assert row["Partition"] == "NonVerified"
            assert row["Disposition"] == evidence["Result"] == "SyntheticRejection"
            assert row["Reason"] == "fixture only"
        else:
            assert row["Partition"] == "Verified"
            assert row["Disposition"] is row["Reason"] is None
            assert evidence["EvidenceSource"] == "synthetic exact lookup"
            assert evidence["ObservedAtUtc"] == "2026-11-22"


def check_synthetic(executable):
    with tempfile.TemporaryDirectory() as directory:
        data = contract_fixture(Path(directory))

        def command(operation):
            return [*executable, "catalog", operation, "--snapshot", directory, "--revision", data["revision"].upper()]

        for operation, cases in (("search", data["searches"]), ("get", data["details"])):
            for case in cases:
                check_contract_result(cli(command, operation, case["arguments"]), case, data["revision"])
    print("Synthetic CLI catalog contract passed")


def check_browsing(executable):
    with tempfile.TemporaryDirectory() as directory:
        snapshot = Path(directory)
        data = contract_fixture(snapshot)
        command = [*executable, "catalog", "search", "--snapshot", directory, "--revision", data["revision"]]

        def run(*options, ok=True):
            result = run_bounded("browse catalog", command + list(options), text=True, capture_output=True)
            if ok:
                assert result.returncode == 0 and not result.stderr, result.stderr
            else:
                assert result.returncode == 1 and not result.stdout
                assert json.loads(result.stderr)["Code"] == "OperationFailed"
            return result.stdout

        options = ("--name", "Synthetic", "--page-size", "1")
        first = run(*options, "--table")
        second = run(*options, "--page", "2", "--table")
        for page, text in enumerate((first, second), 1):
            assert f"Page {page} of 2" in text and "caller-labelled" in text
            assert data["searches"][0]["ids"][page - 1] in text and "Synthetic App" in text
            assert "Alternate Name" not in text
            assert ("Next: --page 2" in text) == (page == 1)
            assert run(*options, "--page", str(page)) == run(*options, "--offset", str(page - 1))
        assert json.loads(run("--page", "1"))["PageSize"] == 25
        assert "Last page: --page 2" in run(*options, "--table", "--page", "3")
        assert "No matches" in run("--table", "--name", "absent")
        mixed = run("--table", "--include-non-verified")
        assert "NonVerified" in mixed and "(no name)" in mixed and "Alternate Name | Synthetic App" in mixed
        for args in [("--page", "0"), ("--page", "-1"), ("--page", "2147483647", "--page-size", "100"),
                     ("--page", "2", "--offset", "1"), ("--table", "--offset", "0"),
                     ("--table", "--json"), ("--table", "--projection", "full"), ("--table", "--table")]:
            run(*args, ok=False)

        path = snapshot / "applications.json"
        doc = json.loads(path.read_bytes())
        record = doc["Applications"][data["searches"][0]["ids"][0]]["Records"]["Discovery///"]
        label = "Café\n\x1b[31m\u202e\u2028" + "x" * 200
        record["Attributes"]["SourceClaims"][0]["Name"] = label
        path.write_text(json.dumps(doc))
        text = run("--table", "--name", "Café")
        assert "Café" in text and "…" in text and len(text.splitlines()) == 4
        assert "\x1b" not in text and "\u202e" not in text and "x" * 81 not in text
        exact = json.loads(run("--projection", "compact", "--name", "Café"))
        assert exact["Applications"][0]["MatchedNames"] == [label]
    print("Catalog table, page/offset parity and terminal-safe labels passed")


def synthetic_search(executable, snapshot, *options):
    result = run_bounded("synthetic search", [
        *executable, "catalog", "search", "--snapshot", str(snapshot), "--revision", SYNTHETIC_REVISION,
        *options], stdout=subprocess.PIPE, check=True)
    return json.loads(result.stdout)["Applications"]


def check_audience(executable):
    with tempfile.TemporaryDirectory() as directory:
        snapshot = Path(directory)
        contract_fixture(snapshot)
        verified = snapshot / "applications.verified-evidence.json"
        non_verified = snapshot / "applications.non-verified.json"
        observations = json.loads(verified.read_bytes())
        rejected = json.loads(non_verified.read_bytes())
        rows = dict(observations["Applications"])
        rows[SYNTHETIC_NON_VERIFIED] = rejected["Applications"][SYNTHETIC_NON_VERIFIED]["Evidence"]
        for known, values in (
            (True, ["AzureADMultipleOrgs", "AzureADMyOrg", "PersonalMicrosoftAccount",
                    "AzureADandPersonalMicrosoftAccount"]),
            (False, [None, "Unknown", "azureadmultipleorgs", ""]),
        ):
            for app_id, value in zip(sorted(rows), values, strict=True):
                rows[app_id]["SignInAudience"] = value
            verified.write_text(json.dumps(observations), encoding="utf-8")
            non_verified.write_text(json.dumps(rejected), encoding="utf-8")
            for projection in ("full", "compact"):
                matches = synthetic_search(executable, snapshot, "--projection", projection, "--include-non-verified")
                assert [match["AppId"] for match in matches] == sorted(rows)
                for match in matches:
                    row = rows[match["AppId"]]
                    assert match["VerificationEvidence"] == row
                    unknown = [] if known else ["SignInAudience"]
                    if row.get("OwnerOutsideTargetTenant") is None:
                        unknown.append("OwnerOutsideTargetTenant")
                    assert match["UnknownFields"] == unknown, (projection, match)


def check_nullable_grants(executable):
    with tempfile.TemporaryDirectory() as directory:
        snapshot = Path(directory)
        fixture(snapshot, [(None, ["Read", "Write"]), (None, ["Other"]), (RESOURCE, ["Admin"])])

        # An escaped property name must not leak raw Grants into the filtered Claim.
        path = snapshot / "applications.json"
        raw = path.read_bytes()
        assert b'"Grants":' in raw
        path.write_bytes(raw.replace(b'"Grants":', br'"Gr\u0061nts":', 1))

        def search_rows(*options):
            return synthetic_search(executable, snapshot, *options)

        def grants(*options):
            row, = search_rows(*options)
            claim, = row["MatchingEvidence"][0]["Claims"]
            assert "Grants" not in claim["Claim"]
            return claim["MatchingGrants"]

        unnamed = {"ResourceId": None, "Scopes": ["Read", "Write"]}
        identified = {"ResourceId": RESOURCE, "Scopes": ["Admin"]}
        assert grants() == [unnamed, {"ResourceId": None, "Scopes": ["Other"]}, identified]
        assert grants("--scope", "Read", "--scope", "Write") == [unnamed]
        assert grants("--resource", RESOURCE) == [identified]
        for projection in ("full", "compact"):
            options = ("--projection", projection, "--scope", "Read")
            assert len(search_rows(*options)) == 1
            assert not search_rows(*options, "--resource", RESOURCE)
            for scope in ("Other", "Admin"):
                assert not search_rows(*options, "--scope", scope)


def check_batch_lookup(executable):
    with tempfile.TemporaryDirectory(prefix="catalog batch ") as directory:
        snapshot = Path(directory)
        data = contract_fixture(snapshot)
        revision = data["revision"]
        verified = "abcdef00-0000-0000-0000-000000000001"
        ids = [SYNTHETIC_NON_VERIFIED, verified.upper(), OTHER, verified]
        manifest = snapshot / "trusted manifest.json"
        files = {name: hashlib.sha256((snapshot / name).read_bytes()).hexdigest() for name in FILES}
        manifest.write_text(json.dumps({
            "SchemaVersion": 1, "CatalogRevision": revision, "Files": files,
        }), encoding="utf-8")

        def invoke(operation, *options):
            return run_bounded(f"catalog {operation}", [
                *executable, "catalog", operation, "--snapshot", directory,
                "--revision", revision.upper(), *options,
            ], capture_output=True)

        def batch_options(app_ids):
            return [arg for app_id in app_ids for arg in ("--id", app_id)]

        for options in ([], ["--include-non-verified", "--trusted-manifest", str(manifest)]):
            batch = invoke("get-many", *batch_options(ids), *options)
            assert (batch.returncode, batch.stderr) == (0, b""), batch
            expected = [json.loads(invoke("get", "--id", app_id, *options).stdout) for app_id in ids]
            assert json.loads(batch.stdout) == {
                "SchemaVersion": 1, "CatalogRevision": revision,
                "Results": [{"AppId": app_id.lower(), "Result": result}
                            for app_id, result in zip(ids, expected)],
            }
            assert [result["Count"] for result in expected] == [int(bool(options)), 1, 0, 1]

        limit = invoke("get-many", *batch_options([OTHER] * 100))
        assert limit.returncode == 0 and len(json.loads(limit.stdout)["Results"]) == 100
        for options in ([], ["--id", OTHER, "--id"], ["--id", "invalid"],
                        ["--id", OTHER, "--resource", RESOURCE], batch_options([OTHER] * 101)):
            rejected = invoke("get-many", *options)
            assert rejected.returncode == 1 and not rejected.stdout and rejected.stderr, rejected

        evidence_file = snapshot / "applications.verified-evidence.json"
        evidence = json.loads(evidence_file.read_bytes())
        large = "abcdef00-0000-0000-0000-000000000002"
        evidence["Applications"][large]["Extra"] = "x" * 66000
        nested = "leaf"
        for _ in range(58):
            nested = [nested]
        evidence["Applications"][verified]["Extra"] = nested
        evidence_file.write_text(json.dumps(evidence), encoding="utf-8")
        files[evidence_file.name] = hashlib.sha256(evidence_file.read_bytes()).hexdigest()
        manifest.write_text(json.dumps({
            "SchemaVersion": 1, "CatalogRevision": revision, "Files": files,
        }), encoding="utf-8")
        trusted = ["--trusted-manifest", str(manifest)]
        single_results = []
        for app_id in (large, verified):
            single = invoke("get", "--id", app_id, *trusted)
            assert single.returncode == 0 and not single.stderr, single.stderr
            single_results.append(json.loads(single.stdout))
        batch = invoke("get-many", *batch_options([large, verified]), *trusted)
        assert batch.returncode == 0 and not batch.stderr, (batch.returncode, len(batch.stdout), batch.stderr)
        assert [item["Result"] for item in json.loads(batch.stdout)["Results"]] == single_results

        (snapshot / "applications.json").write_bytes((snapshot / "applications.json").read_bytes() + b" ")
        rejected = invoke("get-many", "--id", verified, "--trusted-manifest", str(manifest))
        assert rejected.returncode == 1 and not rejected.stdout
        assert json.loads(rejected.stderr)["Code"] == "OperationFailed"
    print("Batch CLI lookup order, misses, duplicates, limits and trusted snapshot parity passed")


def check_empty_catalog(executable):
    with tempfile.TemporaryDirectory(prefix="catalog journey ") as directory:
        snapshot = Path(directory) / "empty snapshot"
        snapshot.mkdir()
        for filename, (kind, version) in FILES.items():
            (snapshot / filename).write_text(json.dumps({
                "Format": kind, "SchemaVersion": version, "Applications": {},
            }), encoding="utf-8")
        manifest = Path(directory) / "trusted manifest.json"
        manifest.write_text(json.dumps({
            "SchemaVersion": 1,
            "CatalogRevision": SYNTHETIC_REVISION,
            "Files": {name: hashlib.sha256((snapshot / name).read_bytes()).hexdigest() for name in FILES},
        }), encoding="utf-8")
        expected = {"SchemaVersion": 1, "CatalogRevision": SYNTHETIC_REVISION, "Count": 0, "Applications": []}

        def query(path, operation, *options):
            result = run_bounded(f"catalog {operation}", [
                *executable, "catalog", operation, "--snapshot", str(path),
                "--revision", SYNTHETIC_REVISION.upper(), *options,
            ], capture_output=True, text=True)
            assert (result.returncode, result.stderr) == (0, ""), result
            return json.loads(result.stdout)

        for operation, options in (("search", ["--include-non-verified"]), ("get", ["--id", APP])):
            assert query(snapshot, operation, *options) == expected
            assert query(snapshot, operation, *options, "--trusted-manifest", str(manifest)) == expected

        # A BOM is accepted by the parser and still covered by the trusted file digest.
        for name in FILES:
            file = snapshot / name
            file.write_bytes(b"\xef\xbb\xbf" + file.read_bytes())
        receipt = json.loads(manifest.read_bytes())
        receipt["Files"] = {name: hashlib.sha256((snapshot / name).read_bytes()).hexdigest() for name in FILES}
        manifest.write_text(json.dumps(receipt), encoding="utf-8")
        assert query(snapshot, "get", "--id", APP) == expected
        assert query(snapshot, "get", "--id", APP, "--trusted-manifest", str(manifest)) == expected

        populated = Path(directory) / "populated snapshot"
        populated.mkdir()
        fixture(populated)
        assert query(populated, "search", "--name", "No such synthetic application") == expected
        assert query(populated, "get", "--id", OTHER) == expected
        assert query(populated, "search", "--include-non-verified")["Count"] == 1
        match = query(populated, "get", "--id", APP)
        assert match["CatalogRevision"] == SYNTHETIC_REVISION and match["Count"] == 1
        assert [row["AppId"] for row in match["Applications"]] == [APP]
    print("Synthetic CLI empty snapshot, BOM, miss, exact match and provenance contract passed")


def check_exact_validates_unrequested_rows(executable):
    with tempfile.TemporaryDirectory(prefix="catalog selective ") as directory:
        snapshot = Path(directory)
        revision = contract_fixture(snapshot)["revision"]
        requested = "abcdef00-0000-0000-0000-000000000001"
        unrequested = "abcdef00-0000-0000-0000-000000000002"
        docs = {name: json.loads((snapshot / name).read_bytes()) for name in FILES}
        manifest = snapshot / "trusted.json"
        malformed_partition = deepcopy(docs["applications.non-verified.json"])
        malformed_partition["Applications"][SYNTHETIC_NON_VERIFIED]["CatalogRecord"]["Records"] = None
        duplicate_partition = deepcopy(docs["applications.non-verified.json"])
        duplicate = next(iter(duplicate_partition["Applications"].values())).copy()
        duplicate["CatalogRecord"] = docs["applications.json"]["Applications"][unrequested]
        duplicate_partition["Applications"][unrequested] = duplicate
        missing_evidence = deepcopy(docs["applications.verified-evidence.json"])
        del missing_evidence["Applications"][unrequested]

        for changes in (
            {"applications.non-verified.json": malformed_partition},
            {"applications.non-verified.json": duplicate_partition},
            {"applications.verified-evidence.json": missing_evidence},
        ):
            for name, content in (docs | changes).items():
                (snapshot / name).write_text(json.dumps(content), encoding="utf-8")
            manifest.write_text(json.dumps({
                "SchemaVersion": 1, "CatalogRevision": revision,
                "Files": {name: hashlib.sha256((snapshot / name).read_bytes()).hexdigest() for name in FILES},
            }), encoding="utf-8")
            for operation in ("get", "get-many", "search"):
                result = run_bounded(f"catalog {operation} rejects invalid snapshot", [
                    *executable, "catalog", operation, "--snapshot", directory, "--revision", revision,
                    "--id", requested, "--trusted-manifest", str(manifest),
                ], capture_output=True)
                assert result.returncode == 1 and not result.stdout
                assert json.loads(result.stderr)["Code"] == "OperationFailed"
    print("Exact CLI lookup rejects malformed or duplicate unrequested rows and missing evidence")


def check_input_errors(executable):
    with tempfile.TemporaryDirectory(prefix="synthetic-private-path-") as directory:
        snapshot = Path(directory) / "snapshot"
        snapshot.mkdir()
        fixture(snapshot)
        manifest = Path(directory) / "trusted.json"
        manifest.write_text(json.dumps({
            "SchemaVersion": 1,
            "CatalogRevision": SYNTHETIC_REVISION,
            "Files": {name: hashlib.sha256((snapshot / name).read_bytes()).hexdigest() for name in FILES},
        }), encoding="utf-8")
        invalid_snapshot = Path(directory) / "invalid-snapshot"
        invalid_snapshot.mkdir()
        fixture(invalid_snapshot)
        (invalid_snapshot / "applications.json").write_text('{"synthetic-private-content":', encoding="utf-8")
        wrong_revision = "a" * 40
        missing = ("Put all three published catalog files in the directory passed to --snapshot "
                   "and ensure any file passed to --trusted-manifest exists.")
        invalid = ("Use readable, valid published catalog files in --snapshot. If using --trusted-manifest, "
                   "use the trusted manifest for those files and pass its catalog revision to --revision.")

        for operation in ("search", "get"):
            options = ["--id", APP] if operation == "get" else []
            for path, revision, extra, message in (
                (snapshot / "absent", SYNTHETIC_REVISION, [], missing),
                (snapshot, SYNTHETIC_REVISION, ["--trusted-manifest", str(manifest) + ".absent"], missing),
                (invalid_snapshot, SYNTHETIC_REVISION, [], invalid),
                (snapshot, wrong_revision, ["--trusted-manifest", str(manifest)], invalid),
            ):
                result = run_bounded(f"catalog {operation} input error", [
                    *executable, "catalog", operation, "--snapshot", str(path), "--revision", revision,
                    *options, *extra,
                ], capture_output=True, text=True)
                assert (result.returncode, result.stdout) == (1, ""), result
                assert json.loads(result.stderr) == {
                    "SchemaVersion": 1, "Succeeded": False, "Code": "OperationFailed", "Message": message,
                }
    print("CLI catalog input recovery diagnostics passed")


def check_help(snapshot):
    def invoke(*args, input=None):
        return run_bounded(
            "CLI " + (" ".join(args[:2] if args[:1] == ("catalog",) else args[:1]) or "(no arguments)"),
            [*sys.argv[1:], *args], input=input or "", text=True, capture_output=True,
        )

    def help_text(*args):
        result = invoke(*args)
        assert result.returncode == 0 and not result.stderr
        return result.stdout

    overview = help_text("--help")
    assert help_text() == help_text("help") == overview
    assert "tokenforge catalog --help" in overview and "getting-started.md" in overview
    for domain in ("evidence", "flows"):
        commands = next(line.strip() for line in overview.splitlines() if line.strip().startswith(domain + " "))
        assert "validate" in commands.split()[1].split("/"), commands
    catalog_help = help_text("catalog", "--help")
    assert catalog_help == help_text("help", "catalog")
    assert all(file in catalog_help for file in FILES)
    for operation in ("search", "get", "get-many", "get-scope-many", "check", "mcp"):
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
        (("search", *missing_snapshot, "--revision", private, "--page", "1", "--offset", "0"),
         "Use --page or --table without --offset"),
        (("mcp", *missing_snapshot, "--revision", private.ljust(40, "0")), invalid_revision),
        (("mcp", *options, "--authorized-client-id", private), "requires a non-empty GUID"),
        (("mcp", *options, "--" + private), "MCP accepts"),
    ]:
        result = invoke("catalog", *args)
        assert result.returncode == 1 and not result.stdout
        assert private not in result.stderr
        error = json.loads(result.stderr)
        assert error["SchemaVersion"] == 1 and error["Succeeded"] is False
        assert error["Code"] == "OperationFailed" and expected in error["Message"]
        assert f"tokenforge catalog {args[0]} --help" in error["Message"]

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


def check_public_pages(snapshot, ids):
    for page in (1, 2, 83, 84):
        start = (page - 1) * 25
        raw = run(snapshot, "search", "--projection", "compact", "--page", str(page))
        assert raw == run(snapshot, "search", "--projection", "compact", "--offset", str(start))
        rows = [row["AppId"] for row in json.loads(raw)["Applications"]]
        table = run(snapshot, "search", "--table", "--page", str(page)).decode().splitlines()
        assert PIN in table[0] and "caller-labelled" in table[0]
        shown = [line[:36] for line in table[3:] if not line.startswith("Next:")]
        assert shown == rows == ids[start:start + 25]
        if page < 83:
            assert table[-1].startswith(f"Next: --page {page + 1} ")
        if page == 84:
            assert "Last page: --page 83" in table[1]
        print(f"Verified page {page}: {len(rows)} rows matched offset JSON and unpaged IDs")


def check():
    git_env = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
    with tempfile.TemporaryDirectory() as directory:
        snapshot = Path(directory)
        for file in FILES:
            data = run_bounded(f"read pinned catalog blob {file}",
                               ["git", "--no-replace-objects", "show", f"{PIN}:{file}"],
                               env=git_env, stdout=subprocess.PIPE, check=True).stdout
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
            if not options:
                check_public_pages(snapshot, ids)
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
    arguments = sys.argv[1:]
    synthetic_only = arguments[:1] == ["--synthetic-only"]
    executable = arguments[1:] if synthetic_only else arguments
    if not executable:
        raise SystemExit("Usage: python3 tests/PublishedCatalogSearch.test.py [--synthetic-only] <tokenforge command...>")
    check_synthetic(executable)
    check_browsing(executable)
    check_audience(executable)
    check_nullable_grants(executable)
    check_batch_lookup(executable)
    check_empty_catalog(executable)
    check_exact_validates_unrequested_rows(executable)
    check_input_errors(executable)
    if not synthetic_only:
        with tempfile.TemporaryDirectory() as directory:
            check_help(Path(directory))
        check()
