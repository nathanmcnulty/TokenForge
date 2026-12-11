"""Offline CLI/MCP pagination parity and projection bounds on synthetic snapshots."""
from contextlib import contextmanager
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

MCP = runpy.run_path(str(Path(__file__).with_name("PublishedCatalogMcp.test.py")))
REVISION = MCP["CATALOG"]["SYNTHETIC_REVISION"]


@contextmanager
def catalog(directory):
    def command(operation):
        return [*sys.argv[1:], "catalog", operation, "--snapshot", str(directory),
                "--revision", REVISION.upper()]

    with subprocess.Popen(command("mcp"), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          bufsize=0) as process:
        try:
            client = MCP["Client"](process)
            MCP["initialize_client"](client)
            yield command, client
            process.stdin.close()
            assert process.wait(timeout=5) == 0
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def check_compact(client, full, arguments, names):
    compact = client.result("search_applications", dict(arguments, projection="compact"))
    assert compact == {
        **full,
        "Applications": [
            {**{key: value for key, value in row.items() if key != "MatchingEvidence"}, "MatchedNames": matched}
            for row, matched in zip(full["Applications"], names, strict=True)
        ],
    }
    return compact


def check_discovery(client, fixture):
    arguments = {"name": "synthetic app"}
    full = client.result("search_applications", arguments)
    assert client.result("search_applications", dict(arguments, projection="full")) == full
    compact = check_compact(client, full, arguments, [["Synthetic App"], ["Synthetic App"]])
    first = client.result("search_applications", dict(arguments, projection="compact", pageSize=1))
    assert first["NextOffset"] == 1
    second = client.result("search_applications", dict(
        arguments, projection="compact", pageSize=1, offset=first["NextOffset"],
    ))
    assert second["NextOffset"] is None
    assert first["Applications"] + second["Applications"] == compact["Applications"]
    selected, = (row for row in compact["Applications"]
                 if row["VerificationEvidence"]["OwnerOutsideTargetTenant"])
    get = {"appId": selected["AppId"]}
    detail = client.result("get_application", get)
    MCP["check_expected"](detail, fixture["details"][0], fixture["revision"])
    names = [claim["Claim"]["Name"] for record in detail["Applications"][0]["MatchingEvidence"]
             for claim in record["Claims"]]
    assert names == ["Synthetic App", "Alternate Name"]

    arguments = {"includeNonVerified": True, "pageSize": 2}
    first = client.result("search_applications", arguments)
    check_compact(client, first, arguments, [["Alternate Name", "Synthetic App"]] * 2)
    second_arguments = dict(arguments, offset=first["NextOffset"])
    second = client.result("search_applications", second_arguments)
    check_compact(client, second, second_arguments, [[], []])
    assert second["NextOffset"] is None
    app, = (row for row in second["Applications"] if row["Partition"] == "NonVerified")
    assert client.result("get_application", {"appId": app["AppId"]})["Applications"] == []
    result = client.result("get_application", {"appId": app["AppId"], "includeNonVerified": True})
    MCP["check_expected"](result, fixture["details"][2], fixture["revision"])
    empty_arguments = dict(arguments, offset=2147483647)
    empty = client.result("search_applications", empty_arguments)
    check_compact(client, empty, empty_arguments, [])

    permission = fixture["searches"][5]
    filters = dict(permission["arguments"], tenancyEvidence="owner-outside-target-tenant")
    full = client.result("search_applications", filters)
    MCP["check_expected"](full, permission, fixture["revision"])
    check_compact(client, full, filters, [["Synthetic App"]])
    for mismatch in ({"tenancyEvidence": "owner-not-outside-target-tenant"},
                     {"resourceId": MCP["CATALOG"]["OTHER"]},
                     {"scopes": ["read", "Write"]},
                     {"name": "Alternate Name"},
                     {"appId": fixture["searches"][3]["ids"][0], "tenancyEvidence": "owner-not-outside-target-tenant"}):
        empty = client.result("search_applications", {**filters, **mismatch, "projection": "compact"})
        assert empty["Count"] == 0 and empty["Applications"] == []

    for case, names in zip(fixture["details"], [
        [["Alternate Name", "Synthetic App"]], [], [[]], [],
    ], strict=True):
        exact = case["arguments"]
        full = client.result("search_applications", exact)
        assert [row["AppId"] for row in full["Applications"]] == case["ids"]
        check_compact(client, full, exact, names)


def check_projection(directory):
    # LastSeenAt is read during evidence projection. A non-string value makes
    # projection fail for that row, while the row still qualifies for counting.
    ids = [f"abcdef00-0000-0000-0000-{index:012d}" for index in range(1, 8)]
    projected = ids[2:4]
    resource = MCP["CATALOG"]["RESOURCE"]
    names = {ids[1]: "Unrelated", ids[2]: "Sample Édition", ids[4]: "Unrelated"}
    applications = {
        app_id: {"AppId": app_id, "Records": {"Fixture": {
            "LastSeenAt": "2026-01-01T00:00:00Z" if app_id in projected else 0,
            "Attributes": {"SourceClaims": [{
                "Name": names.get(app_id, "Sample"),
                "Grants": [{"ResourceId": f" {resource.upper()} ", "Scopes": ["Read", "Prøfile.Read"]}],
            }]},
        }}}
        for app_id in reversed(ids)
    }
    evidence = {app_id: {"EvidenceSource": "fixture", "ObservedAtUtc": "2026-01-01"}
                for app_id in ids}
    for (file, (kind, version)), rows in zip(MCP["FILES"].items(), (applications, {}, evidence)):
        payload = json.dumps({
            "Format": kind, "SchemaVersion": version, "Applications": rows,
        }).replace('"Read"', r'"R\u0065ad"')
        (directory / file).write_text(payload, encoding="utf-8")

    with catalog(directory) as (_, client):
        for filters, offset, count in (
            ({}, 2, 7),
            ({"resourceId": resource}, 2, 7),
            ({"name": "sample"}, 1, 5),
            ({"name": "sample", "resourceId": resource, "scopes": ["Read"]}, 1, 5),
            ({"name": "sample", "resourceId": resource, "scopes": ["Read", "Prøfile.Read"]}, 1, 5),
        ):
            page = client.result("search_applications", dict(filters, offset=offset, pageSize=2))
            assert page["Count"] == count and page["NextOffset"] == offset + 2, page
            assert [row["AppId"] for row in page["Applications"]] == projected, page
            assert all(len(row["MatchingEvidence"]) == 1 for row in page["Applications"]), page

            for boundary in (count, count + 1, 2147483647):
                empty = client.result("search_applications", dict(filters, offset=boundary, pageSize=2))
                assert empty == {**page, "Offset": boundary, "NextOffset": None, "Applications": []}, empty

            # The same marker fails when requested in the page.
            assert "error" in client.call("search_applications", dict(filters, offset=0, pageSize=1))
            assert "error" in client.call("search_applications", dict(filters, offset=count - 1, pageSize=1))

            # Compact projection needs only match fields, even for a row within the page.
            compact = client.result("search_applications", dict(filters, projection="compact", pageSize=1))
            assert compact["Count"] == count and compact["NextOffset"] == 1
            first, = compact["Applications"]
            assert first["AppId"] == ids[0] and first["MatchedNames"] == ["Sample"]
            assert "MatchingEvidence" not in first
        unicode_match = client.result("search_applications", {"name": "édition", "projection": "compact"})
        assert unicode_match["Count"] == 1
        assert unicode_match["Applications"][0]["AppId"] == ids[2]
        assert unicode_match["Applications"][0]["MatchedNames"] == ["Sample Édition"]
    print("Projection bounds passed for two-row pages and empty pages; off-page matches counted")

    # Building candidate buckets must not surface metadata errors from an excluded partition.
    nonverified_file = directory / "applications.non-verified.json"
    nonverified = json.loads(nonverified_file.read_bytes())
    other = MCP["CATALOG"]["OTHER"]
    nonverified["Applications"][other] = {"CatalogRecord": {
        "AppId": other, "Records": {"Fixture": {"Attributes": {"SourceClaims": [{"Name": 42, "Grants": {}}]}}},
    }}
    nonverified_file.write_text(json.dumps(nonverified), encoding="utf-8")
    with catalog(directory) as (_, client):
        for selector, count in (({"resourceId": resource}, len(ids)), ({"name": "sample"}, 5)):
            filters = dict(selector, projection="compact")
            first = client.result("search_applications", filters)
            assert first["Count"] == count
            assert client.result("search_applications", filters) == first
            assert "error" in client.call("search_applications", dict(filters, includeNonVerified=True))
            assert client.result("search_applications", filters) == first


def check_cli_pages(command, client):
    def invoke(*arguments, operation="search"):
        return subprocess.run([*command(operation), *arguments], capture_output=True, text=True, timeout=15)

    legacy = invoke("--include-non-verified")
    assert legacy.returncode == 0 and not legacy.stderr
    unpaged = json.loads(legacy.stdout)
    assert set(unpaged) == {"SchemaVersion", "CatalogRevision", "Count", "Applications"}

    for projection in ("full", "compact"):
        pages = []
        for offset in (0, 2, 4, 2147483647):
            result = invoke("--projection", projection, "--page-size", "2", "--offset", str(offset),
                            "--include-non-verified")
            assert result.returncode == 0 and not result.stderr
            page = json.loads(result.stdout)
            assert page == client.result("search_applications", {
                "projection": projection, "pageSize": 2, "offset": offset, "includeNonVerified": True,
            })
            pages.extend(page["Applications"])
        whole = json.loads(invoke("--projection", projection, "--include-non-verified").stdout)
        assert pages == whole["Applications"]
        assert set(whole) == set(unpaged)
        if projection == "full":
            assert whole == unpaged

    offset_only = json.loads(invoke("--offset", "1", "--name", "synthetic app").stdout)
    assert offset_only == client.result("search_applications", {"offset": 1, "name": "synthetic app"})
    assert offset_only["PageSize"] == 25
    for arguments in (("--page-size", "0"), ("--page-size", "101"), ("--offset", "-1"),
                      ("--offset", "2147483648"), ("--projection", "COMPACT")):
        rejected = invoke(*arguments)
        assert rejected.returncode == 1 and not rejected.stdout and rejected.stderr
    nonsearch = invoke("--id", MCP["CATALOG"]["APP"], "--page-size", "2", operation="get")
    assert nonsearch.returncode == 1 and not nonsearch.stdout and nonsearch.stderr
    print("CLI pages and compact results match MCP. Legacy shape and argument validation passed.")


def main():
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python3 tests/PublishedCatalogMcpPagination.test.py <tokenforge command...>")
    with tempfile.TemporaryDirectory() as directory:
        fixture = MCP["CATALOG"]["contract_fixture"](Path(directory))
        with catalog(directory) as (command, client):
            for size in (1, 2):
                MCP["check_queries"](command, client, fixture, page_size=size)
            check_discovery(client, fixture)
            check_cli_pages(command, client)
    with tempfile.TemporaryDirectory() as directory:
        check_projection(Path(directory))


if __name__ == "__main__":
    main()
