"""Smoke test for the local validation entry point."""
from importlib import import_module
import sys
from unittest.mock import patch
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

    def test_health_override_requires_both_paths(self):
        for args in [('-HealthNativeExecutable', '/private/health'),
                     ('-NativeExecutable', 'catalog', '-HealthNativeExecutable', ' ')]:
            with self.subTest(args=args):
                result = self.invoke(*args)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(json.loads(result.stdout)['reason'], 'HealthNativeExecutableInvalid')
                self.assertNotIn('/private/health', result.stdout + result.stderr)

    def test_catalog_override_is_scoped_to_catalog_suites(self):
        scripts = str(Path(__file__).resolve().parents[1] / 'scripts')
        with patch.object(sys, 'path', [scripts, *sys.path]):
            pipeline = import_module('Invoke-TokenForgePipelineContracts')
        with patch.dict(os.environ, TOKENFORGE_TEST_NATIVE='health'), patch.object(
                pipeline, '_run_suite', lambda _: os.environ['TOKENFORGE_TEST_NATIVE']):
            for name in pipeline.SUITES:
                expected = 'catalog' if name in ('PublicCatalogPublication', 'CatalogReviewStaging') else 'health'
                self.assertEqual(pipeline.run_suite(name, 'catalog'), expected, name)
                self.assertEqual(os.environ['TOKENFORGE_TEST_NATIVE'], 'health')
                self.assertEqual(pipeline.run_suite(name), 'health')

    def test_unreviewed_runtime_fails_before_running_suites(self):
        with tempfile.TemporaryDirectory(prefix='private package ') as directory:
            root = Path(directory)
            module = root / 'src/TokenForge'
            (module / 'lib/net10.0').mkdir(parents=True)
            source = Path(__file__).resolve().parents[1] / 'src/TokenForge/TokenForge.psd1'
            (module / source.name).write_bytes(source.read_bytes())
            (module / 'lib/net10.0/TokenForge.Credentials.dll').write_bytes(b'fixture')
            native = root / 'tokenforge'
            native.write_text('#!/bin/sh\nexit 1\n')
            native.chmod(0o700)
            result = self.invoke('-NativeExecutable', str(native))
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(directory, result.stdout + result.stderr)
            summary = json.loads(result.stdout)
            self.assertEqual(summary['code'], 'SetupFailed')
            self.assertEqual(summary['reason'], 'HealthRuntimeUnavailable')
            self.assertEqual(summary['passed'], 0)
            self.assertNotIn('suites', summary)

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
