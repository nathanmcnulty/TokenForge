"""Smoke test for the source-only local validation entry point."""
import json
from pathlib import Path
import subprocess
import unittest


class PipelineContracts(unittest.TestCase):
    def test_source_only_summary(self):
        result = subprocess.run(
            ['pwsh', '-NoProfile', '-File', './scripts/Invoke-TokenForgeLocalValidation.ps1',
             '-Preset', 'PipelineContracts'],
            cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True, timeout=600)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        summary = json.loads(result.stdout)
        self.assertEqual((summary['code'], summary['exitStatus']), ('Success', 0))
        self.assertTrue(summary['python'])
        self.assertEqual(len(summary['suites']), 17)
        for key in ('passed', 'failed', 'skipped'):
            self.assertEqual(summary[key], sum(suite[key] for suite in summary['suites']))
        self.assertEqual(summary['failed'], 0)
        print(json.dumps(summary))
        for suite in summary['suites']:
            self.assertEqual(suite['exitStatus'], 0)
            if suite['name'] == 'PublicHealthSync.Tests.ps1':
                self.assertGreater(suite['skipped'], 0)
            else:
                self.assertGreater(suite['passed'], 0, suite['name'])


if __name__ == '__main__':
    unittest.main()
