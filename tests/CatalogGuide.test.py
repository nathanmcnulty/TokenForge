"""Replay the trusted checkout's offline guide with a real Linux executable."""

import contextlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
GUIDE = DOCS / "getting-started.md"
MATRIX = runpy.run_path(str(ROOT / "scripts/Generate-CatalogCapabilities.py"))
APP = "abcdef00-0000-0000-0000-000000000002"


def check_links():
    # The module ZIP carries Markdown under docs/ but only selected JSON files.
    index = DOCS / "history/validation-receipts.md"
    for page in (GUIDE, index, MATRIX["DOCUMENT"]):
        for link in re.findall(r"\]\(([^)]+)\)", page.read_text(encoding="utf-8")):
            if link.startswith("https://"):
                continue
            name, _, anchor = link.partition("#")
            target = (page.parent / name).resolve() if name else page
            assert target.is_relative_to(DOCS) and target.suffix == ".md" and target.is_file(), link
            if anchor:
                headings = re.findall(r"^#+ (.+)$", target.read_text(encoding="utf-8"), re.M)
                assert anchor in [h.lower().replace(" ", "-") for h in headings], link


def check_drift(directory):
    path = directory / "comparison.md"
    start, end = MATRIX["START"], MATRIX["END"]
    update = MATRIX["update"]
    stale = f"before\n{start}\nstale\n{end}\nafter\n"
    path.write_text(stale, encoding="utf-8")
    with contextlib.redirect_stderr(io.StringIO()) as diff:
        assert update(path, "new", False) == 1
    assert path.read_text() == stale and "-stale" in diff.getvalue() and "+new" in diff.getvalue()
    assert update(path, "new", True) == update(path, "new", False) == 0
    assert path.read_text() == stale.replace("stale", "new")
    for broken in ("no markers", stale * 2, end + start):
        path.write_text(broken, encoding="utf-8")
        try:
            update(path, "new", True)
        except ValueError:
            assert path.read_text() == broken
        else:
            raise AssertionError("Expected malformed markers to fail closed")


def check_guide(executable, directory):
    # Recreate only the documented layout, using the checkout's matching bindings.
    (directory / "tokenforge").symlink_to(executable)
    (directory / "src").symlink_to(ROOT / "src")
    shutil.copytree(DOCS / "examples", directory / "examples")
    blocks = re.findall(r"^```(\w+)\n(.*?)^```$", GUIDE.read_text(encoding="utf-8"), re.M | re.S)
    assert [lang for lang, _ in blocks] == ["bash"] * 4 + ["python", "powershell", "bash"]
    check, search, lookup, mcp, python, powershell, miss = [code for _, code in blocks]

    def bash(script):
        return subprocess.run(["bash", "--noprofile", "--norc", "-eu", "-c", script],
                              cwd=directory, text=True, capture_output=True, timeout=30)

    manifest = directory / "examples/catalog-trusted.json"
    saved = manifest.read_bytes()
    manifest.rename(directory / "saved.json")
    failed = bash(check)
    assert failed.returncode == 1 and json.loads(failed.stderr)["Reason"] == "MissingCatalogInput"
    manifest.write_bytes(saved.replace(b"01234567", b"11234567", 1))
    failed = bash(check)
    assert failed.returncode == 1 and json.loads(failed.stderr)["Reason"] == "InvalidCatalogInput"
    manifest.write_bytes(saved)

    result = bash("\n".join([check, search, lookup, mcp, miss, lookup]))
    assert result.returncode == 0 and not result.stderr, result.stderr
    summary, first, second, detail, init, listed, page, exact, missing, retry = map(
        json.loads, result.stdout.splitlines())
    assert summary["Succeeded"] and summary["ManifestValidated"] and not summary["ScopeEvidenceLoaded"]
    assert (summary["VerifiedApplicationCount"], summary["NonVerifiedApplicationCount"]) == (3, 0)
    assert first["Count"] == second["Count"] == 2
    assert first["Applications"][0]["MatchedNames"] == ["Example Calendar"]
    assert first["NextOffset"] == second["Offset"] == 1 and second["NextOffset"] is None
    assert second["Applications"][0]["MatchedNames"] == ["Example Notes"]
    assert second["Applications"][0]["AppId"] == APP
    assert detail["Count"] == 1 and detail["Applications"][0]["AppId"] == APP
    assert "SignInAudience" in detail["Applications"][0]["UnknownFields"]
    assert detail["EvidenceSummary"]["LookupStatus"] == "matched"
    assert detail["EvidenceSummary"]["SnapshotTrust"] == "manifestVerified"
    assert init["result"]["protocolVersion"] == "2025-11-25"
    assert {t["name"] for t in listed["result"]["tools"]} == {"search_applications", "get_application"}
    assert page["result"]["structuredContent"] == second
    assert exact["result"]["structuredContent"] == detail
    assert missing["Count"] == 0 and missing["EvidenceSummary"]["LookupStatus"] == "noMatchInSelectedPartition"
    assert retry == detail

    for command in ([sys.executable, "-c", python], ["pwsh", "-NoProfile", "-NonInteractive", "-Command", powershell]):
        output = subprocess.run(command, cwd=directory, capture_output=True, text=True, timeout=30,
                                env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=str(ROOT / "python/src")))
        assert output.returncode == 0 and not output.stderr, output.stderr
        assert output.stdout.splitlines() == [f"Example Notes {APP}", "matched"], output.stdout


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 2:
        sys.exit("Usage: python3 tests/CatalogGuide.test.py /path/to/tokenforge")
    check_links()
    with tempfile.TemporaryDirectory(prefix="guide practice ") as scratch:
        check_drift(Path(scratch))
        check_guide(Path(sys.argv[1]).resolve(strict=True), Path(scratch))
    print("Passed: packaged links, matrix drift and markers, CLI, stdio MCP, Python, PowerShell, missing/mismatched inputs and retry")
