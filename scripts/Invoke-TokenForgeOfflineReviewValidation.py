#!/usr/bin/env python3
"""Run the offline review, handoff and regression fixtures on Linux."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import shutil
import sys
import traceback
import unittest


PRESETS = {
    "Review": ("OfflineCatalogReview.test.py", "CatalogMetadataCoverage.test.py"),
    "Handoff": ("OfflineReviewKit.test.py", "EvidenceArchiveVerification.test.py"),
    "Regression": ("LabWorkerHealth.test.py", "LabHealthMonitor.test.py", "EvidenceBackup.test.py",
                   "LinuxReleaseQualification.test.py", "CatalogDisagreements.test.py",
                   "CatalogAudienceRecovery.test.py"),
    "CatalogEvidence": ("CatalogEvidenceQuality.test.py",),
}
TESTS = Path(__file__).resolve().parents[1] / "tests"


class ValidationResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.passed = 0

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed += 1


def configure_environment():
    if sys.platform != "linux" or sys.version_info < (3, 10):
        raise RuntimeError("Linux and Python 3.10 or later are required")
    for command in ("git", "sha256sum"):
        if not shutil.which(command):
            raise RuntimeError(f"Required local command missing: {command}")

    for name in tuple(os.environ):
        if name.startswith("GIT_") or name in (
            "TOKENFORGE_REVIEW_TEST_BINARY", "TOKENFORGE_REVIEW_TEST_MODULE",
        ):
            del os.environ[name]
    os.environ.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TEMPLATE_DIR="",
        GIT_ALLOW_PROTOCOL="",
        GIT_TERMINAL_PROMPT="0",
    )
    sys.dont_write_bytecode = True
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"


def collect_tests(files):
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for filename in files:
        spec = spec_from_file_location(filename.removesuffix(".test.py"), TESTS / filename)
        module = module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        selected = unittest.TestSuite(
            loader.loadTestsFromTestCase(case)
            for name, case in sorted(vars(module).items())
            if isinstance(case, type) and issubclass(case, unittest.TestCase)
            and case.__module__ == module.__name__ and name == case.__name__
        )
        if not selected.countTestCases():
            raise RuntimeError(f"No module-owned tests collected from {filename}")
        suite.addTests(selected)
    return suite


def validate(preset, native=None):
    files = PRESETS[preset]
    summary = dict(preset=preset, files=files, status="setup_error", tests_run=0,
                   passed=0, failures=0, errors=0, skipped=0,
                   expected_failures=0, unexpected_successes=0)
    try:
        configure_environment()
        if preset == "CatalogEvidence":
            if not native or not native.is_file() or not os.access(native, os.X_OK):
                raise RuntimeError("CatalogEvidence requires --native with a trusted Linux executable")
            os.environ["TOKENFORGE_TEST_NATIVE"] = str(native.resolve(strict=True))
        elif native is not None:
            raise RuntimeError("--native is only supported for CatalogEvidence")
        if preset == "Regression" and sys.version_info < (3, 11):
            raise RuntimeError("Regression requires Python 3.11 or later")
        if preset == "Regression" and not shutil.which("ssh-keygen"):
            raise RuntimeError("Regression requires OpenSSH ssh-keygen for offline receipt verification")
        summary["status"] = "collection_error"
        suite = collect_tests(files)
        summary["status"] = "runner_error"
        result = unittest.TextTestRunner(stream=sys.stderr, resultclass=ValidationResult).run(suite)
    except (Exception, SystemExit, KeyboardInterrupt):
        traceback.print_exc(file=sys.stderr)
        return summary

    if not result.wasSuccessful():
        status = "failed"
    elif preset in ("Regression", "CatalogEvidence") and result.skipped:
        status = "incomplete"
    elif not result.testsRun or not (result.passed or result.expectedFailures):
        status = "no_completed_tests"
    else:
        status = "passed"
    summary.update(
        status=status, tests_run=result.testsRun, passed=result.passed,
        failures=len(result.failures), errors=len(result.errors), skipped=len(result.skipped),
        expected_failures=len(result.expectedFailures),
        unexpected_successes=len(result.unexpectedSuccesses),
    )
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--preset", required=True, choices=PRESETS)
    parser.add_argument("--native", type=Path, help="trusted executable for CatalogEvidence")
    args = parser.parse_args()
    # Preserve stdout for the summary and send fixture output, including child output, to stderr.
    sys.stdout.flush()
    with os.fdopen(os.dup(sys.stdout.fileno()), "w", encoding="utf-8") as output:
        os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
        summary = validate(args.preset, args.native)
        print(json.dumps(summary), file=output)
    return 0 if summary["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
