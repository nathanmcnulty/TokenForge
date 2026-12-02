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


def check_projection(directory):
    # LastSeenAt is read during evidence projection. A non-string value makes
    # projection fail for that row, while the row still qualifies for counting.
    ids = [f"abcdef00-0000-0000-0000-{index:012d}" for index in range(1, 8)]
    projected = ids[2:4]
    resource = MCP["CATALOG"]["RESOURCE"]
    applications = {
        app_id: {"AppId": app_id, "Records": {"Fixture": {
            "LastSeenAt": "2026-01-01T00:00:00Z" if app_id in projected else 0,
            "Attributes": {"SourceClaims": [{
                "Name": "Unrelated" if app_id in (ids[1], ids[4]) else "Sample",
                "Grants": [{"ResourceId": resource, "Scopes": ["Read"]}],
            }]},
        }}}
        for app_id in reversed(ids)
    }
    evidence = {app_id: {"EvidenceSource": "fixture", "ObservedAtUtc": "2026-01-01"}
                for app_id in ids}
    for (file, (kind, version)), rows in zip(MCP["FILES"].items(), (applications, {}, evidence)):
        (directory / file).write_text(json.dumps({
            "Format": kind, "SchemaVersion": version, "Applications": rows,
        }), encoding="utf-8")

    with catalog(directory) as (_, client):
        for filters, offset, count in (
            ({}, 2, 7),
            ({"name": "sample"}, 1, 5),
            ({"name": "sample", "resourceId": resource, "scopes": ["Read"]}, 1, 5),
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
    print("Projection bounds passed for two-row pages and empty pages; off-page matches counted")


def main():
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python3 tests/PublishedCatalogMcpPagination.test.py <tokenforge command...>")
    with tempfile.TemporaryDirectory() as directory:
        fixture = MCP["CATALOG"]["contract_fixture"](Path(directory))
        with catalog(directory) as (command, client):
            for size in (1, 2):
                MCP["check_queries"](command, client, fixture, page_size=size)
    with tempfile.TemporaryDirectory() as directory:
        check_projection(Path(directory))


if __name__ == "__main__":
    main()
