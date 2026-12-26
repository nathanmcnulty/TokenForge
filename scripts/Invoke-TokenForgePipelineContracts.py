"""Run the offline Python pipeline suites and emit bounded per-file results."""
from importlib import import_module
import json
import os
import sys
import unittest

runner = import_module('Invoke-TokenForgeOfflineReviewValidation')
SUITES = (
    'CatalogCandidateImport', 'AppIdBatchReview', 'PublicIngestionContracts',
    'PrivateSignInGapIntake', 'LabAppIdReview', 'PublicCatalogPublication',
    'CatalogReviewStaging', 'VerifiedCoverage', 'SignInCatalogGapAssembly',
    'EntraCsvAssembly', 'DiscoveryCoverage',
)


def run_suite(name):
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
    os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
    # Keep fixture and subprocess output out of the machine-readable report.
    with os.fdopen(os.dup(sys.stdout.fileno()), 'w') as output:
        os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
        results = [run_suite(name) for name in SUITES]
        print(json.dumps(results), file=output)
    sys.exit(max(row['exitStatus'] for row in results))
