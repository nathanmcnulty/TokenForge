"""Suite selection and unittest collection shared by the local validation runners."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import sys
import unittest


TESTS = Path(__file__).resolve().parents[2] / "tests"


def python_suites(files):
    if not isinstance(files, list) or not files:
        raise ValueError("Expected a nonempty Python suite list")
    for name in files:
        if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+\.test\.py", name)
                or not (TESTS / name).is_file()):
            raise ValueError("Invalid or missing Python suite")
    if len(set(files)) != len(files):
        raise ValueError("Duplicate Python suite")
    return tuple(files)


def load_presets():
    return json.loads((TESTS / "presets.json").read_text(encoding="utf-8"))


class ValidationResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.passed = 0

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed += 1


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
