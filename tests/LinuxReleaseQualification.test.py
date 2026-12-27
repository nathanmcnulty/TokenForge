"""Offline negative and transition tests with synthetic inputs only."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/Invoke-TokenForgeLinuxQualification.py"
EXAMPLE = ROOT / "docs/examples/linux-release-pins.json"
spec = importlib.util.spec_from_file_location("qualification", SCRIPT)
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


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
                driver.preset_summary(json.dumps(row | changes), "OfflineCatalog")

    def test_failed_upgrade_probes_original_installation_again(self):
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
                if probes[-1] == "candidate":
                    raise subprocess.CalledProcessError(7, command, stderr=b"synthetic-private-marker")
                return json.dumps({"manifestSha256": "1" * 64, "version": "1.0.0"})
            if "install" in command:
                return b""
            self.assertEqual(command, ("true",))

        self.addCleanup(os.umask, os.umask(0o077))
        with patch.object(sys, "argv", self.args), patch.object(driver, "stage", stage), patch("builtins.print"), \
                patch.object(driver, "environment", return_value={}), patch.object(driver, "offline", offline), \
                patch.object(driver, "installed_modes", return_value=[]):
            self.assertEqual(driver.main(), 1)
        self.assertEqual(probes, ["baseline", "candidate", "baseline"])
        checks = json.loads(self.report.read_bytes())["checks"]
        self.assertEqual(checks["upgrade"]["exitCode"], 7)
        self.assertEqual(checks["rollback"]["status"], "passed")
        self.assertEqual(checks["OfflineCatalog"]["status"], "notRun")
        self.assertNotIn("synthetic-private-marker", self.report.read_text())


if __name__ == "__main__":
    unittest.main()
