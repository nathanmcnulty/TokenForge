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

    nested_cases = [
        {"LastSeenAt": 0, "Attributes": {}},
        {"Attributes": {"SourceClaims": {}}},
        {"Attributes": {"SourceClaims": [None]}},
        {"Attributes": {"SourceClaims": [{"SourceName": 2}]}},
        {"Attributes": {"SourceClaims": [{"Name": []}]}},
        {"Attributes": {"SourceClaims": [{"Name": chr(0xD800)}]}},
        {"Attributes": {"SourceClaims": [{"Grants": {}}]}},
        {"Attributes": {"SourceClaims": [{"Grants": [False]}]}},
        {"Attributes": {"SourceClaims": [{"Grants": [{"ResourceId": 3}]}]}},
        {"Attributes": {"SourceClaims": [{"Grants": [{"Scopes": "Read"}]}]}},
        {"Attributes": {"SourceClaims": [{"Grants": [{"Scopes": [1]}]}]}},
        {"Attributes": {"MetadataConflicts": "conflict"}},
        {"Attributes": {"MetadataConflicts": [{"Field": "Name", "Values": {}}]}},
    ]
    check_command = [*executable, "catalog", "check", *command[len(executable) + 2:]]
    for filename, non_verified in (("applications.json", False), ("applications.non-verified.json", True)):
        path = snapshot / filename
        original = path.read_text(encoding="utf-8")
        for record in [*nested_cases, {"Attributes": {"SourceClaims": [{"Name": "duplicate-probe"}]}}]:
            data = json.loads(original)
            application = next(iter(data["Applications"].values()))
            if non_verified:
                application = application["CatalogRecord"]
            application["Records"] = {"synthetic-record": record}
            payload = json.dumps(data).replace('"Name": "duplicate-probe"', '"Name": "first", "Name": "second"')
            path.write_text(payload, encoding="utf-8")
            for entry_point in (check_command, command):
                process = subprocess.run(entry_point, input="", capture_output=True, text=True, timeout=10)
                assert process.returncode == 1 and not process.stdout, (filename, record, process)
                assert str(snapshot) not in process.stderr and "synthetic-record" not in process.stderr
                assert json.loads(process.stderr)["Reason"] == "InvalidCatalogInput", process
        path.write_text(original, encoding="utf-8")

    for filename in ("applications.verified-evidence.json", "applications.non-verified.json"):
        path = snapshot / filename
        original = path.read_text(encoding="utf-8")
        data = json.loads(original)
        observation = next(iter(data["Applications"].values()))
        if filename == "applications.non-verified.json":
            observation = observation.setdefault("Evidence", {})
        observation["OwnerOutsideTargetTenant"] = "true"
        path.write_text(json.dumps(data), encoding="utf-8")
        process = subprocess.run(check_command, capture_output=True, text=True, timeout=10)
        assert process.returncode == 1, process
        assert json.loads(process.stderr)["Reason"] == "InvalidCatalogInput", process
        path.write_text(original, encoding="utf-8")
    print("MCP record shape startup contract passed for both partitions")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python3 tests/PublishedCatalogRecordShape.test.py <tokenforge command...>")
    with tempfile.TemporaryDirectory() as directory:
        check(sys.argv[1:], Path(directory))
