"""Replay the offline guide with a trusted Linux binary or extracted Linux x64 package."""

import argparse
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


def check_links(root, pages):
    for page in pages:
        for link in re.findall(r"\]\(([^)]+)\)", page.read_text(encoding="utf-8")):
            if link.startswith("https://"):
                continue
            name, _, anchor = link.partition("#")
            target = (page.parent / name).resolve() if name else page
            assert target.is_relative_to(root) and target.is_file(), link
            if anchor:
                headings = re.findall(r"^#+ (.+)$", target.read_text(encoding="utf-8"), re.M)
                assert anchor in [h.lower().replace(" ", "-") for h in headings], link


def check_package(package):
    # Read the flat native layout directly. Source docs cannot satisfy missing links.
    pages = [package / name for name in (
        "README.md", "getting-started.md", "a1-catalog-search.md", "a2-catalog-mcp.md",
        "goal6-operator-runbook.md", "linux-installed-catalog-qualification.md",
        "m4-linux-x64-reproduction.md", "m4-linux-x64-qualification.md",
    )]
    for page in pages:
        source = DOCS / ("native-cli.md" if page.name == "README.md" else page.name)
        assert page.read_bytes() == source.read_bytes(), page
    assert "](getting-started.md)" in pages[0].read_text(encoding="utf-8")
    assert (package / "src/TokenForge/lib/net10.0/TokenForge.Credentials.dll").is_file()
    check_links(package, pages)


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


def check_guide(directory, guide, scratch, wheel):
    blocks = re.findall(r"^```(\w+)\n(.*?)^```$", guide.read_text(encoding="utf-8"), re.M | re.S)
    assert [lang for lang, _ in blocks] == ["bash"] * 7 + ["python", "powershell", "bash"]
    check, browse, search, lookup, alternate, mcp, install, python, powershell, miss = [code for _, code in blocks]

    def bash(script, cwd=directory, **env):
        return subprocess.run(["bash", "--noprofile", "--norc", "-eu", "-c", script],
                              cwd=cwd, env=dict(os.environ, **env), text=True, capture_output=True, timeout=60)

    # Exercise failures on disposable inputs without changing the installed package.
    recovery = scratch / "recovery"
    recovery.mkdir()
    (recovery / "tokenforge").symlink_to(directory / "tokenforge")
    shutil.copytree(directory / "examples", recovery / "examples")
    manifest = recovery / "examples/catalog-trusted.json"
    saved = manifest.read_bytes()
    manifest.unlink()
    failed = bash(check, recovery)
    assert failed.returncode == 1 and json.loads(failed.stderr)["Reason"] == "MissingCatalogInput"
    manifest.write_bytes(saved.replace(b"01234567", b"11234567", 1))
    failed = bash(check, recovery)
    assert failed.returncode == 1 and json.loads(failed.stderr)["Reason"] == "InvalidCatalogInput"
    manifest.write_bytes(saved)
    assert bash(check, recovery).returncode == 0

    pages = bash(check + "\n" + browse)
    assert pages.returncode == 0 and not pages.stderr, pages.stderr
    assert pages.stdout.count("(manifest verified)") == 2
    first_page, second_page = pages.stdout.split("Next: --page 2")
    assert "Page 1 of 2" in first_page and "Example Calendar" in first_page
    assert "Page 2 of 2" in second_page and APP in second_page and "Example Notes" in second_page

    result = bash("\n".join([check, search, lookup, alternate, mcp, miss, lookup]))
    assert result.returncode == 0 and not result.stderr, result.stderr
    summary, first, second, detail, journal, init, listed, page, alias, exact, missing, retry = map(
        json.loads, result.stdout.splitlines())
    assert summary["Succeeded"] and summary["ManifestValidated"] and not summary["ScopeEvidenceLoaded"]
    assert (summary["VerifiedApplicationCount"], summary["NonVerifiedApplicationCount"]) == (3, 0)
    assert first["Count"] == second["Count"] == 2
    assert first["Applications"][0]["MatchedNames"] == ["Example Calendar"]
    assert first["NextOffset"] == second["Offset"] == 1 and second["NextOffset"] is None
    assert second["Applications"][0]["MatchedNames"] == ["Example Notes"]
    assert second["Applications"][0]["AppId"] == APP
    assert detail["Count"] == 1 and detail["Applications"][0]["AppId"] == APP
    evidence, = detail["Applications"][0]["MatchingEvidence"]
    assert evidence["ObservedAtUtc"] == "2026-01-01T00:00:00Z"
    assert [(c["Source"], c["Claim"]["Name"]) for c in evidence["Claims"]] == [
        ("Practice directory", "Example Notes"), ("Practice index", "Field Journal")]
    assert evidence["MetadataConflicts"] == [{"Field": "Name", "Values": ["Example Notes", "Field Journal"]}]
    assert "SignInAudience" in detail["Applications"][0]["UnknownFields"]
    assert detail["EvidenceSummary"]["LookupStatus"] == "matched"
    assert detail["EvidenceSummary"]["SnapshotTrust"] == "manifestVerified"
    assert init["result"]["protocolVersion"] == "2025-11-25"
    tools = {t["name"]: t for t in listed["result"]["tools"]}
    assert set(tools) == {"search_applications", "get_application"}
    search = tools["search_applications"]
    assert all(word in search["description"] for word in ("Count", "NextOffset", "same claim"))
    assert "MatchedNames" in search["inputSchema"]["properties"]["projection"]["description"]
    assert "EvidenceSummary" in tools["get_application"]["description"]
    assert page["result"]["structuredContent"] == second
    assert journal["Count"] == 1 and journal["Applications"][0]["AppId"] == APP
    assert journal["Applications"][0]["MatchedNames"] == ["Field Journal"]
    assert alias["result"]["structuredContent"] == journal
    assert exact["result"]["structuredContent"] == detail
    assert missing["Count"] == 0 and missing["EvidenceSummary"]["LookupStatus"] == "noMatchInSelectedPartition"
    assert retry == detail

    if wheel:
        installed = bash(install + '\n"$venv/bin/python" -c "import sys; print(sys.executable)"',
                         TF_WHEEL=str(wheel), TMPDIR=str(scratch), PYTHONPATH="", PIP_CONFIG_FILE=os.devnull)
        assert installed.returncode == 0, installed.stderr
        interpreter = installed.stdout.splitlines()[-1]
        assert Path(interpreter).is_relative_to(scratch)
        python_command = [interpreter, "-I", "-c", python]
    else:
        python_command = [sys.executable, "-c", python]
    for command in (python_command, ["pwsh", "-NoProfile", "-NonInteractive", "-Command", powershell]):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH="" if wheel else str(ROOT / "python/src"))
        output = subprocess.run(command, cwd=directory, capture_output=True, text=True, timeout=30, env=env)
        assert output.returncode == 0 and not output.stderr, output.stderr
        assert output.stdout.splitlines() == [f"Example Notes {APP}", "matched"], output.stdout


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run without Python optimization to enable assertions.")
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("executable", type=Path, nargs="?", help="native binary for source binding checks")
    mode.add_argument("--package", type=Path, help="extracted native package root")
    parser.add_argument("--wheel", type=Path, help="trusted local catalog wheel for the package check")
    args = parser.parse_args()
    if bool(args.package) != bool(args.wheel):
        parser.error("Supply --package and --wheel together.")
    check_links(DOCS, [GUIDE, DOCS / "history/validation-receipts.md", MATRIX["DOCUMENT"]])
    with tempfile.TemporaryDirectory(prefix="guide practice ") as temporary:
        scratch = Path(temporary)
        check_drift(scratch)
        if args.package:
            package = args.package.resolve(strict=True)
            check_package(package)
            check_guide(package, package / GUIDE.name, scratch, args.wheel.resolve(strict=True))
            print("Passed: native package docs and separately installed wheel")
        else:
            (scratch / "tokenforge").symlink_to(args.executable.resolve(strict=True))
            (scratch / "src").symlink_to(ROOT / "src")
            shutil.copytree(DOCS / "examples", scratch / "examples")
            check_guide(scratch, GUIDE, scratch, None)
            print("Passed: source docs and bindings")
    print("Passed: links, matrix drift and markers, CLI, stdio MCP, Python, PowerShell, input recovery and retry")
