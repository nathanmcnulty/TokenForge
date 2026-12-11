"""Verify offline catalog preflight and redacted startup diagnostics."""
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


def check_startup_errors(snapshot, revision):
    a1 = runpy.run_path(str(Path(__file__).with_name("PublishedCatalogSearch.test.py")))
    a1["contract_fixture"](snapshot)
    manifest = snapshot / "trusted-manifest.json"
    manifest.write_text(json.dumps({
        "SchemaVersion": 1, "CatalogRevision": revision,
        "Files": {name: hashlib.sha256((snapshot / name).read_bytes()).hexdigest() for name in a1["FILES"]},
    }), encoding="utf-8")

    def run(operation, *options, expected_revision=revision):
        command = [*sys.argv[1:], "catalog", operation, "--snapshot", str(snapshot), "--revision", expected_revision]
        return subprocess.run([*command, *options], input="", capture_output=True, text=True, timeout=10)

    expected = {
        "SchemaVersion": 1, "Succeeded": True, "CatalogRevision": revision,
        "ManifestValidated": False, "VerifiedApplicationCount": 3,
        "NonVerifiedApplicationCount": 1, "ScopeEvidenceLoaded": False,
    }
    for options in ((), ("--trusted-manifest", str(manifest))):
        process = run("check", *options)
        assert process.returncode == 0 and not process.stderr
        assert json.loads(process.stdout) == {**expected, "ManifestValidated": bool(options)}
        assert "synthetic-path-marker-" not in process.stdout

    unexpected = run("check", "--batch-catalog-lookups")
    assert unexpected.returncode == 1 and not unexpected.stdout
    assert "Catalog check accepts" in json.loads(unexpected.stderr)["Message"]

    def check_error(reason, *options, message=None, expected_revision=revision):
        check, mcp = (run(operation, *options, expected_revision=expected_revision) for operation in ("check", "mcp"))
        assert (check.returncode, check.stdout, check.stderr) == (mcp.returncode, mcp.stdout, mcp.stderr)
        assert check.returncode == 1 and not check.stdout
        assert "synthetic-path-marker-" not in check.stderr
        assert "synthetic-content-marker" not in check.stderr
        error = json.loads(check.stderr)
        assert error["Code"] == "OperationFailed" and error["Reason"] == reason, error
        if message is not None:
            assert error["Message"] == message, error

    trusted = ("--trusted-manifest", str(manifest))
    check_error("InvalidCatalogInput", *trusted, expected_revision="a" * 40,
                message="--revision does not match the trusted manifest. "
                        "Use the catalog revision in the independently trusted manifest.")
    for name in a1["FILES"]:
        path = snapshot / name
        original = path.read_bytes()
        path.write_bytes(original + b" ")
        check_error("InvalidCatalogInput", *trusted,
                    message=f"The digest of {name} does not match the trusted manifest. "
                            "Restore that file from the pinned revision.")
        path.write_bytes(original)

    original_manifest = manifest.read_bytes()
    manifest.write_text('{"CatalogRevision":"synthetic-content-marker"}', encoding="utf-8")
    check_error("InvalidCatalogInput", *trusted,
                message="Check the published catalog files, revision and any explicitly supplied manifest.")
    manifest.write_bytes(original_manifest)

    evidence = snapshot / "applications.verified-evidence.json"
    evidence.unlink()

    for content, reason in (
        (None, "MissingCatalogInput"),
        ('{"synthetic-content-marker":', "InvalidCatalogInput"),
        ('{"synthetic-content-marker":true}', "InvalidCatalogInput"),
    ):
        if content is not None:
            evidence.write_text(content, encoding="utf-8")
        check_error(reason)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python3 tests/PublishedCatalogMcpStartup.test.py <tokenforge command...>")
    with tempfile.TemporaryDirectory(prefix="synthetic-path-marker-") as directory:
        check_startup_errors(Path(directory), "0" * 40)
