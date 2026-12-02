"""Check required record objects before the MCP server reads requests."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


def check(executable, snapshot):
    search = runpy.run_path(str(Path(__file__).with_name("PublishedCatalogSearch.test.py")))
    fixture = search["contract_fixture"](snapshot)
    command = [*executable, "catalog", "mcp", "--snapshot", str(snapshot),
               "--revision", fixture["revision"]]

    for filename, non_verified in (("applications.json", False), ("applications.non-verified.json", True)):
        path = snapshot / filename
        original = path.read_text(encoding="utf-8")
        for invalid_records in (None, [], {"synthetic-record": []},
                                {"synthetic-record": {}}, {"synthetic-record": {"Attributes": []}}):
            data = json.loads(original)
            application = next(iter(data["Applications"].values()))
            if non_verified:
                application = application["CatalogRecord"]
            if invalid_records is None:
                del application["Records"]
            else:
                application["Records"] = invalid_records
            path.write_text(json.dumps(data), encoding="utf-8")

            process = subprocess.run(command, input="", capture_output=True, text=True, timeout=10)
            assert process.returncode == 1, (filename, invalid_records, process.returncode)
            assert process.stdout == "", process.stdout
            assert str(snapshot) not in process.stderr and "synthetic-record" not in process.stderr
            error = json.loads(process.stderr)
            assert error["SchemaVersion"] == 1 and error["Succeeded"] is False, error
            assert error["Code"] == "OperationFailed" and error["Reason"] == "InvalidCatalogInput", error
        path.write_text(original, encoding="utf-8")

    process = subprocess.run(command, input="", capture_output=True, text=True, timeout=10)
    assert (process.returncode, process.stdout, process.stderr) == (0, "", ""), process
    print("MCP record shape startup contract passed for both partitions")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python3 tests/PublishedCatalogRecordShape.test.py <tokenforge command...>")
    with tempfile.TemporaryDirectory() as directory:
        check(sys.argv[1:], Path(directory))
