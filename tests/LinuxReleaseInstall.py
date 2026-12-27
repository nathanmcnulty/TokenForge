"""Child of Invoke-TokenForgeLinuxQualification.py. Run inside its isolated scratch root."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys


def install(harness, slot, pins):
    # Keep the installed tree until rollback. The normal harness CLI deletes it on exit.
    packages = {name: slot.parent / item["file"] for name, item in pins["artifacts"].items()}
    args = argparse.Namespace(**packages, nuget_version=pins["nugetVersion"])
    slot.mkdir()
    harness["qualify"](args, slot)


def probe(harness, script, active, shared):
    # One synthetic input persists across the three activations, separate from the
    # deliberately damaged snapshot left by each installed refusal test.
    snapshot = shared / "snapshot"
    contract = shared / "contract.json"
    trusted = shared / "trusted.json"
    if not shared.exists():
        snapshot.mkdir(parents=True)
        fixture = harness["CONTRACT"]["contract_fixture"](snapshot)
        contract.write_text(json.dumps(fixture))
        trusted.write_text(json.dumps({
            "SchemaVersion": 1, "CatalogRevision": fixture["revision"],
            "Files": {name: harness["digest"](snapshot / name) for name in harness["CONTRACT"]["FILES"]},
        }))
    fixture = json.loads(contract.read_bytes())
    exe = active / "native/tokenforge"
    cwd = active / "empty"

    def run(*command, data=None):
        result = subprocess.run(command, input=data, cwd=cwd, capture_output=True, check=True, timeout=120)
        assert not result.stderr
        return result.stdout

    revision = fixture["revision"]
    cli = run(exe, "catalog", "search", "--snapshot", snapshot, "--revision", revision,
              "--trusted-manifest", trusted)
    harness["CONTRACT"]["check_contract_result"](json.loads(cli), fixture["searches"][0], revision)
    # PowerShell rejects linked path components. Use the selected physical installation.
    selected = active.resolve(strict=True)
    module = selected / "module/src/TokenForge/TokenForge.psd1"
    rows = run("pwsh", "-NoProfile", "-NonInteractive", "-File", selected / "check.ps1",
               module, exe.resolve(strict=True), snapshot, contract, trusted)
    harness["check_rows"](map(json.loads, rows.splitlines()), fixture)
    run(selected / "venv/bin/python", "-I", script, "--installed", exe, snapshot, contract, trusted, "trusted")
    assembly = active / "consumer/bin/Debug/net10.0/Consumer.dll"
    rows = run("dotnet", assembly, snapshot, revision, trusted, data=contract.read_bytes())
    harness["check_rows"](json.loads(rows), fixture)
    assert not list(cwd.iterdir())
    print(json.dumps({"manifestSha256": harness["digest"](trusted),
                      "version": json.loads(run(exe, "--version"))["Version"]}))


if __name__ == "__main__":
    if not __debug__ or not sys.flags.isolated:
        sys.exit("Run via the isolated Linux qualification driver.")
    script = Path.cwd() / "tests/InstalledCatalog.test.py"
    harness = runpy.run_path(str(script))
    if sys.argv[1] == "install":
        install(harness, Path(sys.argv[2]), json.load(sys.stdin))
    elif sys.argv[1] == "probe":
        probe(harness, script, Path(sys.argv[2]), Path(sys.argv[3]))
    else:
        sys.exit(2)
