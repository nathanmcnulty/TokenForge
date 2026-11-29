"""Verify redacted MCP startup diagnostics with a generated catalog."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


def check_startup_errors(snapshot, revision):
    a1 = runpy.run_path(str(Path(__file__).with_name("PublishedCatalogSearch.test.py")))
    a1["fixture"](snapshot, [(a1["RESOURCE"], ["Sample.Read"])])
    evidence = snapshot / "applications.verified-evidence.json"
    evidence.unlink()

    command = [*sys.argv[1:], "catalog", "mcp", "--snapshot", str(snapshot), "--revision", revision]
    for content, reason in (
        (None, "MissingCatalogInput"),
        ('{"synthetic-content-marker":', "InvalidCatalogInput"),
        ('{"synthetic-content-marker":true}', "InvalidCatalogInput"),
    ):
        if content is not None:
            evidence.write_text(content, encoding="utf-8")
        process = subprocess.run(command, input="", capture_output=True, text=True, timeout=10)
        assert process.returncode == 1, process.returncode
        assert process.stdout == "", process.stdout
        assert "synthetic-path-marker-" not in process.stderr
        assert "synthetic-content-marker" not in process.stderr
        error = json.loads(process.stderr)
        assert error["Code"] == "OperationFailed", error
        assert error["Reason"] == reason, error


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python3 tests/PublishedCatalogMcpStartup.test.py <tokenforge command...>")
    with tempfile.TemporaryDirectory(prefix="synthetic-path-marker-") as directory:
        check_startup_errors(Path(directory), "0" * 40)
