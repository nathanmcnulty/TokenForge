"""Qualify two trusted local Linux x64 releases offline and rehearse a rollback."""
import argparse
from contextlib import contextmanager, suppress
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET
import zipfile


ROOT = Path(__file__).resolve().parents[1]
TOOLS = {"driver": Path(__file__).resolve(), "helper": ROOT / "tests/LinuxReleaseInstall.py"}
ROLES = ("baseline", "candidate")
FORMATS = {"native_archive": ".tar.gz", "module_zip": ".zip", "wheel": ".whl", "nupkg": ".nupkg"}
# Only these source locations can appear in diagnostics from each preset.
PRESETS = {
    "OfflineCatalog": ("OfflineCatalog.Tests.ps1", "PublishedCatalogJson.Tests.ps1",
                       "PublishedCatalogEnvelope.Tests.ps1"),
    "ReleaseReadiness": ("ReleaseSource.Tests.ps1", "ReleaseAssets.Tests.ps1",
                         "PublicationRecovery.Tests.ps1", "ReleaseReadinessPolicy.Tests.ps1",
                         "NativeStorage.Tests.ps1"),
}
STEPS = ("inputs", "isolation", "baselinePins", "candidatePins", "baselineInstall", "activate",
         "candidateInstall", "upgrade", *PRESETS, "rollback", "originals")


class Rejected(Exception):
    """Only fixed diagnostics may enter the report."""


def require(condition, code):
    if not condition:
        raise Rejected(code)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "DuplicateKey")
    return result


def parse_pins(data):
    pins = json.loads(data, object_pairs_hook=unique)
    require(set(pins) == set(ROLES), "InvalidRoles")
    for role in ROLES:
        pin = pins[role]
        require(set(pin) == {"sourceRevision", "nugetVersion", "artifacts"}, "InvalidPin")
        require(re.fullmatch("[0-9a-f]{40}", pin["sourceRevision"]), "InvalidRevision")
        require(re.fullmatch(r"\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?", pin["nugetVersion"]), "InvalidVersion")
        require(set(pin["artifacts"]) == set(FORMATS), "InvalidSet")
        for key, suffix in FORMATS.items():
            item = pin["artifacts"][key]
            require(set(item) == {"file", "sha256"} and re.fullmatch("[0-9a-f]{64}", item["sha256"]),
                    "InvalidDigest")
            require(re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]*", item["file"]) and item["file"].endswith(suffix),
                    "InvalidFilename")
    require(pins["baseline"]["sourceRevision"] != pins["candidate"]["sourceRevision"], "SameRevision")
    require(any(pins["baseline"]["artifacts"][k]["sha256"] != pins["candidate"]["artifacts"][k]["sha256"]
                for k in FORMATS), "SamePackages")
    return pins


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def environment(work, pester):
    home = work / "home"
    home.mkdir()
    require(pester.name == "Pester.psd1" and pester.is_file(), "MissingPester")
    require(digest(pester.with_name("Pester.ScriptScope.ps1")) ==
            "e81800adbea80275c85defdc491411dc5fe664441e6397ea347ed43ca4e44535", "InvalidPester")
    return {
        "HOME": str(home), "TMPDIR": str(work), "PATH": os.environ["PATH"], "LANG": "C.UTF-8",
        "PSModulePath": str(pester.parent.parent.parent), "POWERSHELL_TELEMETRY_OPTOUT": "1",
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "",
        "DOTNET_CLI_HOME": str(home), "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        "DOTNET_GENERATE_ASPNET_CERTIFICATE": "false", "DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE": "1",
        "DOTNET_BUNDLE_EXTRACT_BASE_DIR": str(work / "bundle"), "UseSharedCompilation": "false",
        "NuGetAudit": "false", "PIP_CONFIG_FILE": os.devnull, "PIP_NO_INDEX": "1",
    }


def offline(env, cwd, *command, data=b"", output=subprocess.PIPE):
    # A PID namespace also reaps descendants on timeout, including any SDK servers.
    # Mount procfs for that namespace so child PIDs resolve in /proc/<pid>/status.
    return subprocess.run(["unshare", "-Ucn", "--pid", "--fork", "--kill-child", "--mount-proc", *command],
                          cwd=cwd, env=env, input=data, stdout=output, stderr=subprocess.PIPE,
                          timeout=600, check=True).stdout


def check_member(name, seen):
    path = Path(name)
    require(not path.is_absolute() and ".." not in path.parts and "\\" not in name
            and path not in seen, "InvalidArchivePath")
    seen.add(path)


def payloads(paths, source, pin):
    """Check package layout and bind the files later reached through the active link."""
    expected = {}
    module_root = "src/TokenForge"
    runtime = f"{module_root}/lib/net10.0/TokenForge.Credentials.dll"
    tracked = {str(p.relative_to(source)): digest(p) for p in (source / module_root).rglob("*") if p.is_file()}
    require(f"{module_root}/TokenForge.psd1" in tracked, "MissingSource")
    with tarfile.open(paths["native_archive"], "r:gz") as archive:
        seen = set()
        for entry in archive:
            check_member(entry.name, seen)
            require(entry.isdir() or entry.isfile(), "InvalidTarEntry")
            name = str(Path(entry.name))
            if name in ("tokenforge", runtime) or name in tracked:
                require(entry.isfile(), "InvalidTarEntry")
                with archive.extractfile(entry) as stream:
                    if name == "tokenforge":
                        header = stream.read(20)
                        require(header[:6] == b"\x7fELF\x02\x01" and header[18:] == b"\x3e\x00", "NotLinuxX64")
                        require(entry.mode & 0o111, "MissingExecuteBit")
                        stream.seek(0)
                    value = hashlib.file_digest(stream, "sha256").hexdigest()
                    if name in tracked:
                        require(value == tracked[name], "NativeSourceMismatch")
                    else:
                        expected[f"native/{name}"] = value
        require("native/tokenforge" in expected and f"native/{runtime}" in expected
                and all(Path(f) in seen for f in tracked), "MissingNativePayload")

    for key in ("module_zip", "wheel", "nupkg"):
        with zipfile.ZipFile(paths[key]) as archive:
            seen = set()
            for member in archive.infolist():
                check_member(member.filename, seen)
                require(not stat.S_ISLNK(member.external_attr >> 16), "LinkedMember")
            if key == "module_zip":
                expected[f"module/{runtime}"] = hashlib.sha256(archive.read(runtime)).hexdigest()
                require(expected[f"module/{runtime}"] == expected[f"native/{runtime}"], "RuntimeMismatch")
                for name, value in tracked.items():
                    require(hashlib.sha256(archive.read(name)).hexdigest() == value, "ModuleSourceMismatch")
                    expected[f"module/{name}"] = value
            elif key == "wheel":
                name = "tokenforge_catalog.py"
                value = hashlib.sha256(archive.read(name)).hexdigest()
                require(value == digest(source / "python/src" / name), "WheelSourceMismatch")
                expected[f"venv/lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages/{name}"] = value
            else:
                spec = ET.fromstring(archive.read("TokenForge.Catalog.nuspec"))
                metadata = spec.findall("{*}metadata")
                require(len(metadata) == 1, "InvalidNuGetMetadata")
                for field, value, reason in (("id", "TokenForge.Catalog", "NuGetIdMismatch"),
                                             ("version", pin["nugetVersion"], "NuGetVersionMismatch")):
                    nodes = metadata[0].findall("{*}" + field)
                    require(len(nodes) == 1 and len(nodes[0]) == 0 and nodes[0].text == value, reason)
                repo = metadata[0].find("{*}repository")
                if repo is not None and "commit" in repo.attrib:
                    require(repo.attrib["commit"] == pin["sourceRevision"], "NuGetSourceMismatch")
                dll = "TokenForge.Catalog.dll"
                expected[f"consumer/bin/Debug/net10.0/{dll}"] = hashlib.sha256(
                    archive.read(f"lib/net10.0/{dll}")).hexdigest()
    return expected


def copy_packages(root, directory, pin, result):
    paths = {}
    result["sha256"] = {}
    for key, item in pin["artifacts"].items():
        path = directory / item["file"]
        require(path.is_file() and not path.is_symlink(), "InvalidPackage")
        paths[key] = root / path.name
        shutil.copyfile(path, paths[key])
        value = digest(paths[key])
        result["sha256"][key] = value
        require(value == item["sha256"], "DigestMismatch")
    return paths


def index_export(env, source):
    # The package staging tests use git ls-files. Index the pristine archive
    # before any test creates files, without linking back to the real checkout.
    offline(env, source, "git", "init", "--quiet", "--template=")
    offline(env, source, "git", "add", "--force", "--", ".")


def stage(env, root, directory, pin, result):
    root.mkdir()
    paths = copy_packages(root, directory, pin, result)
    revision = pin["sourceRevision"]
    require(offline(env, ROOT, "git", "cat-file", "-t", revision) == b"commit\n", "NotCommit")
    result["tree"] = offline(env, ROOT, "git", "rev-parse", revision + "^{tree}").decode().strip()
    with tempfile.TemporaryFile(dir=root) as stream:
        offline(env, ROOT, "git", "archive", "--format=tar", revision, output=stream)
        stream.seek(0)
        with tarfile.open(fileobj=stream) as archive:
            archive.extractall(root / "source", filter="data")
    index_export(env, root / "source")
    return payloads(paths, root / "source", pin)


def installed_modes(output):
    modes = ["caller-labelled", "trusted", "refusal"]
    lines = output.decode().splitlines()
    require([line for line in lines if line.startswith("PASS ")] ==
            [f"PASS {mode}: native CLI, MCP, module ZIP, installed wheel, local-feed NuGet" for mode in modes],
            "IncompleteHarness")
    return modes


PRESET_COUNTS = ("passed", "failed", "skipped", "containersfailed")
PRESET_FAILURES = ("SetupFailed", "TestsFailed", "NoTestsExecuted", "ReportWriteFailed")
SETUP_REASONS = (
    "AttestationEnvironmentSetupFailed", "GitEnvironmentSetupFailed", "PythonUnavailable",
    "NativeExecutableRequired", "NativeExecutableInvalid", "NativeExecutableUnavailable",
    "NativeExecutablePermissionInvalid", "PackagedManifestInvalid", "PackagedVersionMismatch",
    "PackagedModuleSetupFailed", "TestPathsInvalid", "PesterSetupFailed",
)


def preset_summary(output, name, row):
    """Keep safe evidence before deciding whether the preset completed."""
    def reject_constant(_):
        raise Rejected("InvalidPresetReport")

    require(output and output.strip(), "MissingPresetReport")
    try:
        summary = json.loads(output, object_pairs_hook=unique, parse_constant=reject_constant)
    except (ValueError, Rejected, RecursionError):
        raise Rejected("InvalidPresetReport") from None
    require(isinstance(summary, dict), "InvalidPresetReport")
    # Never attribute a different run's diagnostics to this preset.
    require(summary.get("preset", name) == name and summary.get("platform", "linux") == "linux",
            "PresetIdentityMismatch")
    invalid = []
    for key in PRESET_COUNTS:
        value = summary.get(key)
        if type(value) is int and value >= 0:
            row[key] = value
        else:
            invalid.append(key)
    locations = summary.get("failedTests", [])
    if isinstance(locations, list) and locations:
        row["failedTests"] = [
            {"file": item["file"], "line": item["line"]} for item in locations[:32]
            if isinstance(item, dict) and item.get("file") in PRESETS[name]
            and type(item.get("line")) is int and item["line"] > 0
        ]
    code = summary.get("code")
    if code == "SetupFailed" and summary.get("reason") in SETUP_REASONS:
        row["setupReason"] = summary["reason"]
    if code in PRESET_FAILURES:
        raise Rejected(code)
    invalid.extend(key for key in ("preset", "platform") if key not in summary)
    if code != "Success":
        invalid.append("code")
    if summary.get("pester") != "6.2.0":
        invalid.append("pester")
    if not isinstance(locations, list):
        invalid.append("failedTests")
    if invalid:
        row["invalidFields"] = invalid
        raise Rejected("InvalidPresetReport")
    require(row["passed"] > 0 and not row["failed"] and not row["skipped"]
            and not row["containersfailed"] and not locations, "IncompletePreset")


@contextmanager
def check(report, name):
    row = report["checks"][name]
    row["status"] = "failed"
    try:
        yield row
    except Exception as exc:
        row["reason"] = str(exc) if isinstance(exc, Rejected) else type(exc).__name__
        if isinstance(exc, subprocess.CalledProcessError):
            row["exitCode"] = exc.returncode
            if name in PRESETS:
                try:
                    preset_summary(exc.stdout, name, row)
                except Rejected as failure:
                    row["reason"] = str(failure)
                else:
                    row["reason"] = "PresetProcessFailed"
        raise
    row["status"] = "passed"


@contextmanager
def finalize(action, *args):
    """Each action records its own check. Keep the first failure if cleanup also fails."""
    try:
        yield
    except BaseException:
        with suppress(Exception):
            action(*args)
        raise
    else:
        action(*args)


def verify_originals(args, report):
    with check(report, "originals") as row:
        files = {name: (path, report["toolSha256"][name]) for name, path in TOOLS.items()}
        for role in ROLES:
            for key, item in report["pins"][role]["artifacts"].items():
                files[f"{role}.{key}"] = (getattr(args, role) / item["file"], item["sha256"])
        mismatches = []
        for name, (path, expected) in files.items():
            try:
                if not path.is_symlink() and path.is_file() and digest(path) == expected:
                    continue
            except OSError:
                pass
            mismatches.append(name)
        if mismatches:
            row["mismatches"] = mismatches
            raise Rejected("QualificationToolChanged" if TOOLS.keys() & mismatches else "OriginalChanged")


def qualify(args, report, work):
    with check(report, "inputs"):
        report["toolSha256"] = {name: digest(path) for name, path in TOOLS.items()}
        require(platform.system() == "Linux" and platform.machine() == "x86_64", "LinuxX64Required")
        pins = parse_pins(args.pins.read_bytes())
        report["pins"] = pins
        helper = work / TOOLS["helper"].name
        shutil.copyfile(TOOLS["helper"], helper)
        require(digest(helper) == report["toolSha256"]["helper"], "QualificationToolChanged")
    with check(report, "isolation"):
        env = environment(work, args.pester_manifest.resolve())
        offline(env, work, "true")
    expected = {}
    for role in ROLES:
        with check(report, role + "Pins") as row:
            expected[role] = stage(env, work / role, getattr(args, role), pins[role], row)
    active = work / "active"
    shared = work / "shared"
    child = [sys.executable, "-I", "-B", helper]

    def install(role):
        root = work / role
        with check(report, role + "Install") as row:
            output = offline(env, root / "source", *child, "install", root / "install",
                             data=json.dumps(pins[role]).encode())
            row["modes"] = installed_modes(output)

    def switch(role, step):
        root = work / role
        with check(report, step) as row:
            row["role"] = role
            link = work / "next"
            link.symlink_to(root / "install")
            link.replace(active)
            require(active.resolve(strict=True) == root / "install", "UnexpectedTarget")
            for name, value in expected[role].items():
                require(digest(active / name) == value, "InstalledDigestMismatch")
            row["nativeSha256"] = expected[role]["native/tokenforge"]
            result = json.loads(offline(env, root / "source", *child, "probe", active, shared),
                                object_pairs_hook=unique)
            require(re.fullmatch(r"[0-9a-f]{64}", result["manifestSha256"])
                    and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", result["version"]), "InvalidProbe")
            row.update(version=result["version"], manifestSha256=result["manifestSha256"])
            first = report["checks"]["activate"]
            if step != "activate":
                require(row["manifestSha256"] == first["manifestSha256"], "SnapshotChanged")
            if step == "rollback":
                require(row["version"] == first["version"], "RollbackVersionMismatch")

    with finalize(verify_originals, args, report):
        install("baseline")
        switch("baseline", "activate")
        with finalize(switch, "baseline", "rollback"):
            install("candidate")
            switch("candidate", "upgrade")
            for name in PRESETS:
                with check(report, name) as row:
                    output = offline(env, work / "candidate/source", "pwsh", "-NoProfile", "-NonInteractive",
                                     "-File", "scripts/Invoke-TokenForgeLocalValidation.ps1", "-Preset", name,
                                     "-NativeExecutable", active.resolve(strict=True) / "native/tokenforge")
                    row["exitCode"] = 0
                    preset_summary(output, name, row)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("pins", *ROLES, "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--pester-manifest", type=Path,
                        default=Path.home() / ".local/share/powershell/Modules/Pester/6.2.0/Pester.psd1")
    args = parser.parse_args()
    report = {
        "schemaVersion": 1, "scope": "linux-x64-offline", "outcome": "failed",
        "interfaces": ["nativeCLI", "stdioMCP", "PowerShellZIP", "PythonWheel", "NuGetConsumer"],
        "checks": {name: {"status": "notRun"} for name in STEPS},
        "unavailableGates": ["hostedCI", "otherPlatforms", "liveAuthentication", "signing", "publication"],
        "limitations": ["Trusted operator pins, no independent rebuild or provenance attestation",
                        "Synthetic catalog and temporary side-by-side installations only",
                        "No in-place migration or deployment verification"],
    }
    os.umask(0o077)
    if any(parent.is_symlink() for parent in args.report.absolute().parents):
        parser.error("Report directory must not contain links")
    with args.report.open("x", encoding="utf-8") as target:
        try:
            with tempfile.TemporaryDirectory(prefix="tf-release-") as tmp:
                qualify(args, report, Path(tmp))
            if all(row["status"] == "passed" for row in report["checks"].values()):
                report["outcome"] = "passed"
        except Exception as exc:
            report["error"] = type(exc).__name__
        json.dump(report, target, indent=2)
        target.write("\n")
    print(report["outcome"])
    return int(report["outcome"] != "passed")


if __name__ == "__main__":
    sys.exit(main())
