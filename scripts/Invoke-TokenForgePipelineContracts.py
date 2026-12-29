"""Run the offline Python pipeline suites and emit bounded per-file results."""
import argparse
from contextlib import nullcontext
from unittest.mock import patch
from importlib import import_module
import json
import os
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
runner = import_module('Invoke-TokenForgeOfflineReviewValidation')
SUITES = (
    'CatalogCandidateImport', 'AppIdBatchReview', 'PublicIngestionContracts',
    'PrivateSignInGapIntake', 'LabAppIdReview', 'PublicCatalogPublication',
    'CatalogReviewStaging', 'VerifiedCoverage', 'SignInCatalogGapAssembly',
    'EntraCsvAssembly', 'DiscoveryCoverage', 'CatalogQualityGates', 'ScriptSharedLibrary',
)


def run_suite(name, catalog_native=None):
    # Test modules can read the executable at import time or in a test.
    use_catalog = catalog_native and name in ('PublicCatalogPublication', 'CatalogReviewStaging')
    environment = patch.dict(os.environ, TOKENFORGE_TEST_NATIVE=catalog_native) if use_catalog else nullcontext()
    with environment:
        return _run_suite(name)


def _run_suite(name):
    filename = name + '.test.py'
    try:
        suite = runner.collect_tests([filename])
        result = unittest.TextTestRunner(stream=sys.stderr, resultclass=runner.ValidationResult).run(suite)
    except (Exception, SystemExit):
        return dict(name=filename, passed=0, failed=1, skipped=0, exitStatus=1)
    failed = len(result.failures) + len(result.errors) + len(result.unexpectedSuccesses)
    return dict(name=filename, passed=result.passed, failed=failed, skipped=len(result.skipped),
                exitStatus=int(not result.wasSuccessful() or not result.passed))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog-native")
    args = parser.parse_args()
    # This runner can also be invoked directly. Fixtures push to disposable local remotes.
    for key in tuple(os.environ):
        if key.startswith('GIT_'):
            del os.environ[key]
    os.environ.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT='0')
    os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
    # Keep fixture and subprocess output out of the machine-readable report.
    with os.fdopen(os.dup(sys.stdout.fileno()), 'w') as output:
        os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
        results = [run_suite(name, args.catalog_native) for name in SUITES]
        print(json.dumps(results), file=output)
    sys.exit(max(row['exitStatus'] for row in results))
