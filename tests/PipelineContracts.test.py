"""Smoke test for the source-only local validation entry point."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class PipelineContracts(unittest.TestCase):
    def invoke(self, *args, env=None):
        return subprocess.run(
            ['pwsh', '-NoProfile', '-File', './scripts/Invoke-TokenForgeLocalValidation.ps1',
             '-Preset', 'PipelineContracts', *args], env=env,
            cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True, timeout=600)

    def test_whitespace_native_path(self):
        result = self.invoke('-NativeExecutable', '   ')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)['reason'], 'NativeExecutableInvalid')

    def test_source_only_summary(self):
        self.check_summary(self.invoke())

    def test_global_commit_signing_is_ignored(self):
        # Keep user-installed Pester discoverable when replacing HOME.
        module_path = subprocess.check_output(
            ['pwsh', '-NoProfile', '-Command', '$env:PSModulePath'], text=True).strip()
        with tempfile.TemporaryDirectory() as home:
            Path(home, '.gitconfig').write_text('[commit]\n    gpgsign = true\n')
            env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
            env.update(HOME=home, PSModulePath=module_path)
            self.check_summary(self.invoke(env=env))

    def check_summary(self, result):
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
