"""Exercise filtered cache fills and error recovery on synthetic catalog rows."""
import json
from pathlib import Path
import runpy
import tempfile

PAGES = runpy.run_path(str(Path(__file__).with_name("PublishedCatalogMcpPagination.test.py")))
CATALOG = PAGES["MCP"]["CATALOG"]


def check(directory):
    CATALOG["contract_fixture"](directory)
    path = directory / "applications.verified-evidence.json"
    evidence = json.loads(path.read_bytes())
    first, second, unknown = sorted(evidence["Applications"])
    # Only the second matching row has an undecodable audience. It must still
    # fail the cache fill even when it falls outside the requested slice.
    evidence["Applications"][second]["SignInAudience"] = "\ud800"
    path.write_text(json.dumps(evidence), encoding="utf-8")

    with PAGES["catalog"](directory) as (_, client):
        for projection, offset in (("compact", 0), ("full", 99)):
            args = dict(name="Synthetic App", pageSize=1, offset=offset, projection=projection)
            reply = client.call("search_applications", args)
            assert reply["error"]["code"] == -32602, reply

            # Read and Write appear on separate grants on the bad row.
            result = client.result("search_applications", dict(
                args, offset=0, resourceId=CATALOG["RESOURCE"], scopes=["Write", "Read"]))
            assert result["Count"] == 1 and result["Applications"][0]["AppId"] == first
            # A tenancy-only query must include rows without source claims.
            result = client.result("search_applications", dict(
                tenancyEvidence="unknown", includeNonVerified=True, projection=projection))
            assert [row["AppId"] for row in result["Applications"]] == [
                unknown, CATALOG["SYNTHETIC_NON_VERIFIED"]]
        assert client.send("ping")["result"] == {}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as scratch:
        check(Path(scratch))
    print("Filtered cache errors, grant matching and tenancy-only parity passed")
