"""Qualify four trusted, locally built Linux candidate artifacts without building them."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile


TESTS = Path(__file__).resolve().parent
CONTRACT = runpy.run_path(str(TESTS / "PublishedCatalogSearch.test.py"))
MCP = runpy.run_path(str(TESTS / "PublishedCatalogMcp.test.py"))
POWERSHELL = runpy.run_path(str(TESTS / "PublishedCatalogPowerShell.test.py"))
PYTHON = runpy.run_path(str(TESTS / "PublishedCatalogPython.test.py"))
NUGET = runpy.run_path(str(TESTS / "PublishedCatalogPackage.test.py"))


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(label, command, **options):
    return CONTRACT["run_bounded"](label, command, capture_output=True, text=True, timeout=120, **options)


def check_rows(rows, fixture):
    for row, case in zip(rows, fixture["searches"] + fixture["details"], strict=True):
        CONTRACT["check_contract_result"](row, case, fixture["revision"])


def installed_python(exe, snapshot, contract_path, manifest, mode):
    import tokenforge_catalog

    assert Path(tokenforge_catalog.__file__).resolve().is_relative_to(sys.prefix)
    fixture = json.loads(Path(contract_path).read_bytes())
    catalog = tokenforge_catalog.PublishedCatalog(
        snapshot, fixture["revision"].upper(), executable=exe,
        trusted_manifest=manifest if mode != "caller-labelled" else None,
    )
    if mode == "refusal":
        for query in (catalog.search, lambda: catalog.get_application(fixture["details"][0]["ids"][0])):
            error = PYTHON["expect_error"](subprocess.CalledProcessError, query, "exit status 1")
            assert not error.stdout
        return

    rows = []
    for cases, query in ((fixture["searches"], catalog.search), (fixture["details"], catalog.get_application)):
        for case in cases:
            arguments = {PYTHON["ARGUMENTS"][key]: value for key, value in case["arguments"].items()}
            rows.append(query(**arguments))
    check_rows(rows, fixture)


def qualify(args, work):
    native = work / "native"
    module = work / "module"
    with tarfile.open(args.native_archive) as archive:
        archive.extractall(native, filter="data")
    with zipfile.ZipFile(args.module_zip) as archive:
        archive.extractall(module)
    exe = native / "tokenforge"
    psd1 = module / "src/TokenForge/TokenForge.psd1"
    assert exe.is_file() and os.access(exe, os.X_OK), "Native archive must contain executable tokenforge"
    assert psd1.is_file(), "Module ZIP must contain src/TokenForge/TokenForge.psd1"

    cwd = work / "empty"
    cwd.mkdir()
    snapshot = work / "Published snapshot"
    snapshot.mkdir()
    fixture = CONTRACT["contract_fixture"](snapshot)
    contract_path = work / "contract.json"
    contract_path.write_text(json.dumps(fixture), encoding="utf-8")
    trusted = work / "trusted manifest.json"
    trusted.write_text(json.dumps({
        "SchemaVersion": 1, "CatalogRevision": fixture["revision"],
        "Files": {name: digest(snapshot / name) for name in CONTRACT["FILES"]},
    }), encoding="utf-8")

    venv = work / "venv"
    CONTRACT["run_bounded"]("create Python qualification venv",
                            [sys.executable, "-I", "-m", "venv", venv], cwd=cwd, check=True, timeout=120)
    python = venv / "bin/python"
    CONTRACT["run_bounded"]("install qualification wheel",
                            [python, *PYTHON["PIP"], "install", "--no-index", "--no-deps", args.wheel],
                            cwd=cwd, check=True, timeout=120)

    shutil.copyfile(TESTS.parent / "global.json", work / "global.json")
    feed = work / "feed"
    feed.mkdir()
    shutil.copyfile(args.nupkg, feed / f'TokenForge.Catalog.{args.nuget_version}.nupkg')
    config = work / "NuGet.Config"
    config.write_text('<configuration><packageSources><clear/><add key="local" value="feed"/>'
                      '</packageSources></configuration>', encoding="utf-8")
    consumer = NUGET["prepare_consumer"](work, config, work / "packages", args.nuget_version)
    assembly = consumer / "bin/Debug/net10.0/Consumer.dll"
    check_ps = work / "check.ps1"
    check_ps.write_text(POWERSHELL["SMOKE"], encoding="utf-8")

    previous = Path.cwd()
    os.chdir(cwd)
    try:
        versions = {
            "native": json.loads(run("native version", [exe, "--version"], check=True).stdout)["Version"],
            "powershell": run("PowerShell version", ["pwsh", "-NoProfile", "-NonInteractive", "-Command",
                               '$PSVersionTable.PSVersion.ToString(); [Environment]::Version.ToString()'],
                              check=True).stdout.splitlines(),
            "python": run("Python version", [python, "-I", "--version"], check=True).stdout.strip(),
            "dotnetSdk": run(".NET SDK version", ["dotnet", "--version"], check=True).stdout.strip(),
            "dotnetRuntimes": run(".NET runtime inventory", ["dotnet", "--list-runtimes"], check=True).stdout.splitlines(),
        }
        print(json.dumps({"runtimes": versions, "catalogResultSchema": 1, "trustedManifestSchema": 1,
                          "snapshotSchemas": CONTRACT["FILES"], "mcpProtocol": "2025-11-25"}), flush=True)

        for mode in ("caller-labelled", "trusted", "refusal"):
            print(f"Mode: {mode}", flush=True)
            trust_options = ["--trusted-manifest", trusted] if mode != "caller-labelled" else []

            def command(operation):
                return [exe, "catalog", operation, "--snapshot", snapshot,
                        "--revision", fixture["revision"].upper(), *trust_options]

            ps_command = ["pwsh", "-NoProfile", "-NonInteractive", "-File", check_ps,
                          psd1, exe, snapshot, contract_path]
            nuget_command = ["dotnet", assembly, snapshot, fixture["revision"].upper()]
            if trust_options:
                ps_command.append(trusted)
                nuget_command.append(trusted)
            if mode == "refusal":
                with (snapshot / "applications.json").open("ab") as stream:
                    stream.write(b"\n")
                for operation, options in (("search", []), ("get", ["--id", fixture["details"][0]["ids"][0]]),
                                           ("mcp", [])):
                    result = run(f"catalog {operation} refusal", command(operation) + options, input="")
                    assert result.returncode == 1 and not result.stdout, result
                    error = json.loads(result.stderr)
                    assert error["Code"] == "OperationFailed", error
                    if operation == "mcp":
                        assert error["Reason"] == "InvalidCatalogInput", error
                ps_command.append("true")
            else:
                # This walkthrough also checks the CLI envelope against every fixture case.
                MCP["check_snapshot"]([exe], snapshot, fixture, published=False, trust_options=trust_options)

            ps = run(f"PowerShell catalog {mode}", ps_command, check=True)
            assert not ps.stderr, ps.stderr
            run(f"installed Python catalog {mode}",
                [python, "-I", TESTS / Path(__file__).name, "--installed", exe, snapshot, contract_path, trusted, mode],
                check=True)
            nuget = run(f"NuGet catalog {mode}", nuget_command, input=json.dumps(fixture), check=True)
            actual = json.loads(nuget.stdout)
            if mode == "refusal":
                assert not ps.stdout and actual["Type"] == "InvalidDataException", actual
            else:
                check_rows(map(json.loads, ps.stdout.splitlines()), fixture)
                check_rows(actual, fixture)
            assert not list(cwd.iterdir()), "Catalog commands left files in the empty working directory"
            print(f"PASS {mode}: native CLI, MCP, module ZIP, installed wheel, local-feed NuGet", flush=True)
    finally:
        os.chdir(previous)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("native-archive", "module-zip", "wheel", "nupkg"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--nuget-version", default=NUGET["VERSION"])
    parser.add_argument("--source-revision", required=True, help="Full commit used to build the artifacts")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-f]{40}", args.source_revision):
        parser.error("--source-revision must be a full lowercase Git commit")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?", args.nuget_version):
        parser.error("--nuget-version must be a literal package version")
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("This qualification requires Linux x64")
    artifacts = {}
    for name in ("native_archive", "module_zip", "wheel", "nupkg"):
        path = getattr(args, name).resolve()
        if not path.is_file():
            parser.error(f"--{name.replace('_', '-')}: missing package input: {path}")
        setattr(args, name, path)
        artifacts[name] = {"file": path.name, "sha256": digest(path)}
    print(json.dumps({
        "artifactSourceRevision": args.source_revision,
        "artifacts": artifacts,
        "invocation": {
            "nugetVersion": args.nuget_version,
            "pythonIsolated": bool(sys.flags.isolated),
        },
    }), flush=True)

    def log_process(event, values):
        if event == "subprocess.Popen":
            _, command, cwd, _ = values
            print(f"[{cwd or Path.cwd()}] {shlex.join(map(os.fsdecode, command))}", flush=True)

    sys.addaudithook(log_process)
    with tempfile.TemporaryDirectory(prefix="tokenforge-installed-") as work:
        qualify(args, Path(work))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--installed"]:
        installed_python(*sys.argv[2:])
    else:
        try:
            main()
        except subprocess.CalledProcessError as error:
            if error.stderr:
                print(error.stderr, file=sys.stderr)
            raise
