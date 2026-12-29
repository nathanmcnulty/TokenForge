"""Offline negative and transition tests with synthetic inputs only."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
import zipfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/Invoke-TokenForgeLinuxQualification.py"
EXAMPLE = ROOT / "docs/examples/linux-release-pins.json"
spec = importlib.util.spec_from_file_location("qualification", SCRIPT)
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


class Payloads(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.source = root / "source"
        self.paths = {"native_archive": root / "native.tar.gz", "module_zip": root / "module.zip",
                      "wheel": root / "catalog.whl", "nupkg": root / "catalog.nupkg"}
        self.pin = {"sourceRevision": "a" * 40, "nugetVersion": "1.2.3-local"}
        self.runtime = "src/TokenForge/lib/net10.0/TokenForge.Credentials.dll"
        self.module = "src/TokenForge/TokenForge.psm1"
        self.python = "tokenforge_catalog.py"
        tracked = {"src/TokenForge/TokenForge.psd1": b"manifest", self.module: b"module"}
        for name, data in {**tracked, f"python/src/{self.python}": b"python"}.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

        # Only the ELF identification and machine fields are read. No fixture is executed.
        self.exe = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00" + b"payload"
        shared = {**tracked, self.runtime: b"runtime"}
        self.members = {
            "native_archive": {**shared, "tokenforge": self.exe},
            "module_zip": shared,
            "wheel": {self.python: b"python"},
            "nupkg": {"lib/net10.0/TokenForge.Catalog.dll": b"catalog",
                      "TokenForge.Catalog.nuspec": self.nuspec(self.pin["sourceRevision"])},
        }

    @staticmethod
    def nuspec(commit):
        return ('<package xmlns="urn:fixture"><metadata>'
                '<id>TokenForge.Catalog</id><version>1.2.3-local</version>'
                f'<repository type="git" commit="{commit}"/>'
                '</metadata></package>').encode()

    def read_payloads(self):
        with tarfile.open(self.paths["native_archive"], "w:gz") as archive:
            for name, data in self.members["native_archive"].items():
                entry = tarfile.TarInfo("./" + name)
                entry.size = len(data)
                entry.mode = 0o755 if name == "tokenforge" else 0o644
                archive.addfile(entry, io.BytesIO(data))
        for key in ("module_zip", "wheel", "nupkg"):
            with zipfile.ZipFile(self.paths[key], "w") as archive:
                for name, data in self.members[key].items():
                    archive.writestr(name, data)
        return driver.payloads(self.paths, self.source, self.pin)

    def test_installed_paths_and_digests(self):
        version = f"{sys.version_info.major}.{sys.version_info.minor}"
        expected = {
            "native/tokenforge": self.exe,
            f"native/{self.runtime}": b"runtime",
            f"module/{self.runtime}": b"runtime",
            "module/src/TokenForge/TokenForge.psd1": b"manifest",
            f"module/{self.module}": b"module",
            f"venv/lib/python{version}/site-packages/{self.python}": b"python",
            "consumer/bin/Debug/net10.0/TokenForge.Catalog.dll": b"catalog",
        }
        self.assertEqual(self.read_payloads(), {k: hashlib.sha256(v).hexdigest() for k, v in expected.items()})

    def test_runtime_mismatch(self):
        self.members["module_zip"][self.runtime] = b"different runtime"
        with self.assertRaisesRegex(driver.Rejected, "^RuntimeMismatch$"):
            self.read_payloads()

    def test_source_mismatches(self):
        for key, name, reason in (("native_archive", self.module, "NativeSourceMismatch"),
                                  ("module_zip", self.module, "ModuleSourceMismatch"),
                                  ("wheel", self.python, "WheelSourceMismatch")):
            with self.subTest(package=key), patch.dict(self.members[key], {name: b"changed"}):
                with self.assertRaisesRegex(driver.Rejected, f"^{reason}$"):
                    self.read_payloads()

    def test_nuget_identity_must_be_exact_and_unambiguous(self):
        name = "TokenForge.Catalog.nuspec"
        spec = self.members["nupkg"][name]
        for field, expected, other, reason in (
            ("id", "TokenForge.Catalog", "tokenforge.catalog", "NuGetIdMismatch"),
            ("version", self.pin["nugetVersion"], "1.2.3-LOCAL", "NuGetVersionMismatch"),
        ):
            element = f"<{field}>{expected}</{field}>".encode()
            for replacement in (other, expected + " ", ""):
                with self.subTest(field=field, value=replacement), self.assertRaisesRegex(driver.Rejected, reason):
                    self.members["nupkg"][name] = spec.replace(expected.encode(), replacement.encode())
                    self.read_payloads()
            for count in (0, 2):
                with self.subTest(field=field, count=count), self.assertRaisesRegex(driver.Rejected, reason):
                    self.members["nupkg"][name] = spec.replace(element, element * count)
                    self.read_payloads()

    def test_nuget_commit_mismatch(self):
        self.members["nupkg"]["TokenForge.Catalog.nuspec"] = self.nuspec("b" * 40)
        with self.assertRaisesRegex(driver.Rejected, "^NuGetSourceMismatch$"):
            self.read_payloads()

    def test_architecture_mismatch(self):
        self.members["native_archive"]["tokenforge"] = self.exe[:18] + b"\x00\x00" + self.exe[20:]
        with self.assertRaisesRegex(driver.Rejected, "^NotLinuxX64$"):
            self.read_payloads()


class Qualification(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.pins = driver.parse_pins(EXAMPLE.read_bytes())
        self.manifest = self.work / "pins.json"
        self.report = self.work / "report.json"
        self.args = [str(SCRIPT), "--pins", str(self.manifest), "--report", str(self.report)]
        for role, pin in self.pins.items():
            directory = self.work / role
            directory.mkdir()
            self.args.extend(["--" + role, str(directory)])
            for item in pin["artifacts"].values():
                path = directory / item["file"]
                path.write_text(role + item["file"])
                item["sha256"] = driver.digest(path)
        self.manifest.write_text(json.dumps(self.pins))

    def test_package_index_contains_only_pristine_export(self):
        source = self.work / "export"
        docs = source / "docs"
        docs.mkdir(parents=True)
        (source / ".gitignore").write_text("docs/\n")
        (docs / "tracked.md").write_text("exported")
        env = {"PATH": os.environ["PATH"], "HOME": str(self.work), "GIT_CONFIG_NOSYSTEM": "1"}

        def local(env, cwd, *args):
            return subprocess.check_output(args, env=env, cwd=cwd)

        with patch.object(driver, "offline", local):
            driver.index_export(env, source)
        for option, expected in (("--show-toplevel", source), ("--absolute-git-dir", source / ".git")):
            actual = local(env, source, "git", "rev-parse", option).decode().strip()
            self.assertEqual(actual, str(expected.resolve()))
        self.assertFalse((source / ".git/objects/info/alternates").exists())
        (docs / "later.md").write_text("generated during testing")
        self.assertEqual(local(env, source, "git", "ls-files", "--cached", "--", "docs/"),
                         b"docs/tracked.md\n")
        self.assertEqual(local(env, source, "git", "remote"), b"")

    def test_strict_pins(self):
        for before, after in [('"baseline":', '"baseline": {}, "baseline":'),
                              ('"wheel":', '"extra":'),
                              ('TokenForge-linux', '../TokenForge-linux'),
                              (self.pins["candidate"]["sourceRevision"], "main"),
                              (self.pins["candidate"]["sourceRevision"], self.pins["baseline"]["sourceRevision"]),
                              ('0.0.0-local', '*')]:
            with self.subTest(after=after), self.assertRaises(driver.Rejected):
                driver.parse_pins(self.manifest.read_text().replace(before, after))
        self.pins["candidate"]["artifacts"] = self.pins["baseline"]["artifacts"]
        with self.assertRaisesRegex(driver.Rejected, "SamePackages"):
            driver.parse_pins(json.dumps(self.pins))

    def test_packaging_only_change_can_reuse_native_archive(self):
        baseline = self.pins["baseline"]["artifacts"]
        candidate = self.pins["candidate"]["artifacts"]
        self.pins["candidate"]["artifacts"] = baseline | {"module_zip": candidate["module_zip"]}
        self.assertEqual(driver.parse_pins(json.dumps(self.pins)), self.pins)

    def test_receipt_identifies_tools_even_when_pins_are_invalid(self):
        self.manifest.write_text("{}")
        result = subprocess.run([sys.executable, "-I", *self.args], capture_output=True)
        self.assertEqual(result.returncode, 1)
        report = json.loads(self.report.read_bytes())
        self.assertEqual(report["toolSha256"], {
            "driver": hashlib.sha256(SCRIPT.read_bytes()).hexdigest(),
            "helper": hashlib.sha256((ROOT / "tests/LinuxReleaseInstall.py").read_bytes()).hexdigest(),
        })

    def test_changed_helper_copy_stops_before_execution(self):
        self.addCleanup(os.umask, os.umask(0o077))
        with patch.object(sys, "argv", self.args), patch("builtins.print"), patch.object(driver, "offline") as run, \
                patch.object(driver.shutil, "copyfile", side_effect=lambda src, dst: dst.write_bytes(b"changed")):
            self.assertEqual(driver.main(), 1)
        run.assert_not_called()
        report = json.loads(self.report.read_bytes())
        self.assertEqual(report["checks"]["inputs"]["reason"], "QualificationToolChanged")

    def test_changed_and_linked_packages(self):
        candidate = self.pins["candidate"]
        directory = self.work / "candidate"
        item = candidate["artifacts"]["native_archive"]
        path = directory / item["file"]
        path.write_bytes(b"changed")
        result = {}
        with self.assertRaisesRegex(driver.Rejected, "DigestMismatch"):
            driver.copy_packages(self.work, directory, candidate, result)
        self.assertEqual(path.read_bytes(), b"changed")
        self.assertEqual(result["sha256"]["native_archive"], driver.digest(path))
        path.unlink()
        path.symlink_to(self.work / item["file"])
        with self.assertRaisesRegex(driver.Rejected, "InvalidPackage"):
            driver.copy_packages(self.work, directory, candidate, {})

    def test_offline_mounts_proc_for_child_pid_namespace(self):
        env = {"PATH": "/usr/bin"}
        with patch.object(driver.subprocess, "run") as run:
            run.return_value.stdout = b"result"
            result = driver.offline(env, self.work, "pwsh", "-NoProfile", data=b"input")
        run.assert_called_once_with(
            ["unshare", "-Ucn", "--pid", "--fork", "--kill-child", "--mount-proc", "pwsh", "-NoProfile"],
            cwd=self.work, env=env, input=b"input", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=600, check=True,
        )
        self.assertEqual(result, b"result")

    def test_isolation_failure_never_falls_back(self):
        self.addCleanup(os.umask, os.umask(0o077))
        with patch.object(sys, "argv", self.args), patch.object(driver, "environment", return_value={}), \
                patch.object(driver.subprocess, "run", side_effect=PermissionError) as run, \
                patch.object(driver, "stage") as stage, patch("builtins.print"):
            self.assertEqual(driver.main(), 1)
        self.assertEqual(run.call_args.args[0][:2], ["unshare", "-Ucn"])
        stage.assert_not_called()
        report = json.loads(self.report.read_bytes())
        self.assertEqual(report["checks"]["isolation"]["status"], "failed")
        self.assertEqual(report["outcome"], "failed")

    def test_failed_report_and_no_overwrite(self):
        self.manifest.write_text("{}")
        command = [sys.executable, "-I", *self.args]
        self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
        original = self.report.read_bytes()
        report = json.loads(original)
        self.assertEqual(report["outcome"], "failed")
        self.assertEqual(report["checks"]["inputs"]["reason"], "InvalidRoles")
        self.assertEqual(report["checks"]["upgrade"]["status"], "notRun")
        self.assertTrue(report["unavailableGates"])
        self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
        self.assertEqual(self.report.read_bytes(), original)

    def test_archive_paths(self):
        seen = set()
        driver.check_member("tokenforge", seen)
        for name in ("./tokenforge", "/tmp/file", "../file", "src/../file", "a\\b"):
            with self.assertRaises(driver.Rejected):
                driver.check_member(name, seen)

    def test_incomplete_evidence(self):
        with self.assertRaises(driver.Rejected):
            driver.installed_modes(b"PASS trusted: native CLI, MCP, module ZIP, installed wheel, local-feed NuGet")
        row = dict(preset="OfflineCatalog", platform="linux", code="Success", pester="6.2.0",
                   passed=3, failed=0, skipped=0, containersfailed=0)
        for changes in ({"passed": 0}, {"passed": True}, {"failed": 1}, {"skipped": 1},
                        {"containersfailed": 1}, {"preset": "Weekly"}, {"code": "SetupFailed"}):
            with self.assertRaises(driver.Rejected):
                driver.preset_summary(json.dumps(row | changes), "OfflineCatalog", {})

    def failed_rehearsal(self, failure, *, preset_output=None, exit_code=0,
                         fail_rollback=False, change_originals=False):
        probes = []

        def stage(env, root, directory, pin, row):
            slot = root / "install/native"
            slot.mkdir(parents=True)
            exe = slot / "tokenforge"
            exe.write_text(root.name)
            return {"native/tokenforge": driver.digest(exe)}

        def offline(env, cwd, *command, **kwargs):
            if "probe" in command:
                active = command[-2]
                probes.append((active / "native/tokenforge").read_text())
                if failure == "upgrade" and probes[-1] == "candidate":
                    raise subprocess.CalledProcessError(7, command, stderr=b"synthetic-private-marker")
                if len(probes) > 1 and probes[-1] == "baseline":
                    if change_originals:
                        artifacts = self.pins["candidate"]["artifacts"]
                        (self.work / "candidate" / artifacts["wheel"]["file"]).write_bytes(b"changed")
                    if fail_rollback:
                        raise driver.Rejected("SyntheticRollbackFailure")
                return json.dumps({"manifestSha256": "1" * 64, "version": "1.0.0"})
            if "install" in command:
                if failure == "candidateInstall" and cwd.parent.name == "candidate":
                    raise subprocess.CalledProcessError(8, command)
                return b""
            if "-Preset" in command:
                name = command[command.index("-Preset") + 1]
                if failure == name:
                    if exit_code:
                        raise subprocess.CalledProcessError(exit_code, command, output=preset_output,
                                                            stderr=b"synthetic-private-marker")
                    return preset_output
                return json.dumps(dict(preset=name, platform="linux", code="Success", pester="6.2.0",
                                       passed=1, failed=0, skipped=0, containersfailed=0))
            self.assertEqual(command, ("true",))

        self.addCleanup(os.umask, os.umask(0o077))
        with patch.object(sys, "argv", self.args), patch.object(driver, "stage", stage), patch("builtins.print"), \
                patch.object(driver, "environment", return_value={}), patch.object(driver, "offline", offline), \
                patch.object(driver, "installed_modes", return_value=[]):
            self.assertEqual(driver.main(), 1)
        report = json.loads(self.report.read_bytes())
        self.assertEqual(report["outcome"], "failed")
        self.assertNotIn("synthetic-private-marker", self.report.read_text())
        self.assertNotIn(str(self.work), self.report.read_text())
        return report, probes

    def test_failed_upgrade_probes_original_installation_again(self):
        report, probes = self.failed_rehearsal("upgrade")
        self.assertEqual(probes, ["baseline", "candidate", "baseline"])
        checks = report["checks"]
        self.assertEqual(checks["upgrade"]["exitCode"], 7)
        self.assertEqual(checks["rollback"]["status"], "passed")
        self.assertEqual(checks["originals"]["status"], "passed")
        self.assertEqual(checks["OfflineCatalog"]["status"], "notRun")

    def test_failed_candidate_install_still_rechecks_originals(self):
        report, probes = self.failed_rehearsal("candidateInstall")
        self.assertEqual(probes, ["baseline", "baseline"])
        self.assertEqual(report["checks"]["candidateInstall"]["exitCode"], 8)
        self.assertEqual(report["checks"]["originals"]["status"], "passed")

    def test_failed_rollback_alone_still_rechecks_originals(self):
        report, _ = self.failed_rehearsal(None, fail_rollback=True)
        self.assertEqual(report["checks"]["rollback"]["reason"], "SyntheticRollbackFailure")
        self.assertEqual(report["checks"]["originals"]["status"], "passed")

    def test_originals_checks_every_input_after_tool_mismatch(self):
        args = SimpleNamespace(baseline=self.work / "baseline", candidate=self.work / "candidate")
        report = {"pins": self.pins, "checks": {"originals": {}}, "toolSha256": dict.fromkeys(driver.TOOLS, "0" * 64)}
        (args.baseline / self.pins["baseline"]["artifacts"]["native_archive"]["file"]).unlink()
        (args.candidate / self.pins["candidate"]["artifacts"]["nupkg"]["file"]).write_bytes(b"changed")
        with patch.object(driver, "digest", wraps=driver.digest) as digest, \
                self.assertRaisesRegex(driver.Rejected, "QualificationToolChanged"):
            driver.verify_originals(args, report)
        self.assertEqual(digest.call_count, 9)  # Two tools and all seven surviving packages.
        self.assertCountEqual(report["checks"]["originals"]["mismatches"],
                              ["driver", "helper", "baseline.native_archive", "candidate.nupkg"])

    def test_zero_exit_with_skips_keeps_counts_and_rolls_back(self):
        counts = dict(passed=23, skipped=1, failed=0, containersfailed=0)
        summary = dict(preset="OfflineCatalog", platform="linux", code="Success", pester="6.2.0", **counts)
        report, probes = self.failed_rehearsal("OfflineCatalog", preset_output=json.dumps(summary))
        self.assertEqual(probes, ["baseline", "candidate", "baseline"])
        checks = report["checks"]
        self.assertEqual(checks["OfflineCatalog"], {
            "status": "failed", "reason": "IncompletePreset", "exitCode": 0, **counts,
        })
        self.assertEqual(checks["ReleaseReadiness"]["status"], "notRun")
        self.assertEqual(checks["rollback"]["status"], "passed")
        self.assertEqual(checks["originals"]["status"], "passed")

    def test_zero_exit_invalid_fields_only_retains_valid_counts(self):
        summary = dict(preset="OfflineCatalog", platform="linux", code="synthetic-private-marker",
                       pester="6.2.0", passed=22, failed=True, skipped=-1, containersfailed=0)
        report, _ = self.failed_rehearsal("OfflineCatalog", preset_output=json.dumps(summary))
        self.assertEqual(report["checks"]["OfflineCatalog"], {
            "status": "failed", "reason": "InvalidPresetReport", "exitCode": 0,
            "invalidFields": ["failed", "skipped", "code"], "passed": 22, "containersfailed": 0,
        })

    def test_zero_exit_with_failures_retains_scoped_locations(self):
        counts = dict(passed=0, failed=2, skipped=0, containersfailed=1)
        location = {"file": "PublishedCatalogEnvelope.Tests.ps1", "line": 15}
        summary = dict(preset="OfflineCatalog", platform="linux", code="Success", pester="6.2.0",
                       failedTests=[location, {"file": "ReleaseSource.Tests.ps1", "line": 1}], **counts)
        report, _ = self.failed_rehearsal("OfflineCatalog", preset_output=json.dumps(summary))
        self.assertEqual(report["checks"]["OfflineCatalog"], {
            "status": "failed", "reason": "IncompletePreset", "exitCode": 0, "failedTests": [location], **counts,
        })

    def test_missing_invalid_and_inconsistent_process_reports(self):
        valid = dict(preset="OfflineCatalog", platform="linux", code="Success", pester="6.2.0",
                     passed=1, failed=0, skipped=0, containersfailed=0)
        for output, reason in (
            (None, "MissingPresetReport"), (b" \n", "MissingPresetReport"),
            (b"synthetic-private-marker", "InvalidPresetReport"), (b"[]", "InvalidPresetReport"),
            (b'{"passed":1,"passed":2}', "InvalidPresetReport"),
            (b'{"passed":NaN}', "InvalidPresetReport"),
            (json.dumps(valid | {"preset": "ReleaseReadiness"}), "PresetIdentityMismatch"),
            (json.dumps(valid), "PresetProcessFailed"),
        ):
            with self.subTest(reason=reason, output=output):
                report = {"checks": {"OfflineCatalog": {}}}
                with self.assertRaises(subprocess.CalledProcessError), driver.check(report, "OfflineCatalog"):
                    raise subprocess.CalledProcessError(7, [], output=output, stderr=b"synthetic-private-marker")
                row = report["checks"]["OfflineCatalog"]
                self.assertEqual(row["reason"], reason)
                self.assertEqual(row["exitCode"], 7)
                self.assertEqual("passed" in row, reason == "PresetProcessFailed")
                self.assertNotIn("synthetic-private-marker", json.dumps(report))

    def test_setup_reasons_are_allowlisted(self):
        for reason in ("PesterSetupFailed", "/private/path"):
            row = {}
            with self.assertRaisesRegex(driver.Rejected, "^SetupFailed$"):
                driver.preset_summary(json.dumps(dict(code="SetupFailed", reason=reason)), "OfflineCatalog", row)
            self.assertEqual(row, {"setupReason": reason} if reason == "PesterSetupFailed" else {})

    def test_preset_rollback_and_original_failures_remain_independent(self):
        summary = {"code": "TestsFailed", "failed": 2, "failedTests": [
            {"file": "NativeStorage.Tests.ps1", "line": 27, "extra": "omit"},
            {"file": "/absolute/Private.Tests.ps1", "line": 1},
            {"file": "OfflineCatalog.Tests.ps1", "line": 2},
            {"file": "NativeStorage.Tests.ps1", "line": True},
        ]}
        report, _ = self.failed_rehearsal("ReleaseReadiness", preset_output=json.dumps(summary),
                                          exit_code=9, fail_rollback=True, change_originals=True)
        self.assertEqual(report["error"], "CalledProcessError")
        checks = report["checks"]
        self.assertEqual(checks["OfflineCatalog"]["status"], "passed")
        self.assertEqual(checks["OfflineCatalog"]["passed"], 1)
        self.assertEqual(checks["ReleaseReadiness"], {
            "status": "failed", "exitCode": 9, "reason": "TestsFailed", "failed": 2,
            "failedTests": [{"file": "NativeStorage.Tests.ps1", "line": 27}],
        })
        self.assertEqual(checks["rollback"]["reason"], "SyntheticRollbackFailure")
        self.assertEqual(checks["originals"], {
            "status": "failed", "reason": "OriginalChanged", "mismatches": ["candidate.wheel"],
        })


if __name__ == "__main__":
    unittest.main()
