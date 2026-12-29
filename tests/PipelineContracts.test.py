"""Smoke test for the local validation entry point."""
from importlib import import_module
import sys
from unittest.mock import patch
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PRESETS = json.loads((ROOT / 'tests/presets.json').read_text(encoding='utf-8'))
PIPELINE = PRESETS['pester']['PipelineContracts']


class PipelineContracts(unittest.TestCase):
    def test_registry_matches_runners(self):
        runner = (ROOT / 'scripts/Invoke-TokenForgeLocalValidation.ps1').read_text()
        choices = re.search(r"ValidateSet\(([^)]+)\)\]\s*\[string\]\$Preset", runner)[1]
        self.assertCountEqual(re.findall(r"'(\w+)'", choices), PRESETS['pester'])
        selections = [preset['files'] for preset in PRESETS['pester'].values()]
        selections += [PRESETS['sourceOnly']['packageSuites'], [PIPELINE['isolatedPester']]]
        for files in selections:
            self.assertTrue(files)
            self.assertEqual(len(files), len(set(files)))
            for name in files:
                self.assertRegex(name, r'^[A-Za-z0-9_.-]+\.Tests\.ps1$')
                self.assertTrue((ROOT / 'tests' / name).is_file(), name)

    def test_native_workflow_selection(self):
        workflow = (ROOT / '.github/workflows/native.yml').read_text()
        selection = re.search(
            r'(?ms)^          (\. ./scripts/TokenForgeValidation\.ps1\n.*?'
            r'^          \$result = Invoke-Pester [^\n]+)', workflow,
        )[1]
        paths = self.capture_pester_selection(selection)
        self.assertEqual(paths, ['tests/' + name for name in PRESETS['pester']['Native']['files']])

    def test_source_only_selection(self):
        paths = self.capture_pester_selection('& ./scripts/Test-TokenForge.ps1 -SourceOnly')
        excluded = set(PRESETS['sourceOnly']['packageSuites'])
        candidates = (ROOT / 'tests').rglob('*.Tests.ps1')
        self.assertEqual(paths, sorted(
            (path.relative_to(ROOT).as_posix() for path in candidates if path.name not in excluded),
            key=str.casefold,
        ))

    def capture_pester_selection(self, command):
        # Run the real selectors up to the Pester boundary without running the suites.
        harness = """
            $ErrorActionPreference = 'Stop'
            Remove-Item Env:TOKENFORGE_TEST_NATIVE, Env:TOKENFORGE_TEST_BASE_PACKAGE -ErrorAction SilentlyContinue
            function Save-TestPaths {
                param([string[]]$Path, [switch]$PassThru, [string]$Output)
                $paths = @($Path | ForEach-Object {
                    [IO.Path]::GetRelativePath($PWD.Path, (Resolve-Path -LiteralPath $_).Path)
                })
                Write-Host (ConvertTo-Json -InputObject $paths -Compress)
                [pscustomobject]@{ PassedCount = 1; FailedCount = 0; FailedContainersCount = 0 }
            }
            Set-Alias Invoke-Pester Save-TestPaths
        """
        result = subprocess.run(
            ['pwsh', '-NoProfile', '-NonInteractive', '-Command', harness + command],
            cwd=ROOT, text=True, capture_output=True, timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout.splitlines()[-1])

    def test_python_selections(self):
        with patch.object(sys, 'path', [str(ROOT / 'scripts'), *sys.path]):
            from tokenforge_lib.validation import python_suites
        selections = [preset['files'] for preset in PRESETS['offline'].values()]
        for files in selections + [[row['file'] for row in PIPELINE['python']]]:
            self.assertEqual(python_suites(files), tuple(files))
        name = 'ScriptSharedLibrary.test.py'
        for files in ([], [None], [name, name], ['../tests/' + name], ['missing.test.py'], ['SignIns.Tests.ps1']):
            with self.subTest(files=files), self.assertRaises(ValueError):
                python_suites(files)

    def test_invalid_offline_requirements_fail_before_collection(self):
        with patch.object(sys, 'path', [str(ROOT / 'scripts'), *sys.path]):
            runner = import_module('Invoke-TokenForgeOfflineReviewValidation')
        valid = runner.PRESETS['Regression']
        for key, value in [('failOnSkips', None), ('requiresNative', 0), ('requiresSshKeygen', 'false'),
                           ('minPython', [3]), ('minPython', [3, True]), ('files', [])]:
            for entry in (valid | {key: value}, {k: v for k, v in valid.items() if k != key}):
                with self.subTest(entry=entry), patch.dict(runner.PRESETS, Regression=entry), \
                        patch.object(runner, 'configure_environment') as setup, patch.object(runner.traceback, 'print_exc'):
                    summary = runner.validate('Regression')
                    self.assertEqual((summary['status'], summary['tests_run']), ('setup_error', 0))
                    setup.assert_not_called()

    def invoke(self, *args, env=None):
        return subprocess.run(
            ['pwsh', '-NoProfile', '-File', './scripts/Invoke-TokenForgeLocalValidation.ps1',
             '-Preset', 'PipelineContracts', *args], env=env,
            cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True, timeout=600)

    def test_whitespace_native_path(self):
        result = self.invoke('-NativeExecutable', '   ')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)['reason'], 'NativeExecutableInvalid')

    def copy_pester(self, parent):
        source = subprocess.check_output([
            'pwsh', '-NoProfile', '-Command',
            "(Get-Module -ListAvailable Pester | Where-Object Version -eq '6.2.0' | "
            "Select-Object -First 1).ModuleBase"], text=True).strip()
        self.assertTrue(source)
        module = Path(parent, 'private modules', 'Pester', '6.2.0')
        shutil.copytree(source, module)
        return module

    def test_damaged_pester_is_a_setup_failure(self):
        with tempfile.TemporaryDirectory(prefix='private modules ') as temp:
            module = self.copy_pester(temp)
            (module / 'Pester.ScriptScope.ps1').write_text('# unrelated file\n')
            args = ['-PesterManifest', str(module / 'Pester.psd1')]
            result = self.invoke(*args)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(temp, result.stdout + result.stderr)
            summary = json.loads(result.stdout)
            self.assertEqual(summary['code'], 'SetupFailed')
            self.assertEqual(summary['reason'], 'PesterSetupFailed')
            self.assertNotIn('suites', summary)
            source_run = subprocess.run(
                ['pwsh', '-NoProfile', '-File', './scripts/Test-TokenForge.ps1', '-SourceOnly', *args],
                cwd=Path(__file__).resolve().parents[1], text=True, capture_output=True, timeout=20)
            self.assertNotEqual(source_run.returncode, 0)
            self.assertIn('Pester.ScriptScope.ps1', source_run.stderr)
            self.assertNotIn('Running tests', source_run.stdout)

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
                expected = 'catalog' if name in ('PublicCatalogPublication.test.py', 'CatalogReviewStaging.test.py') else 'health'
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
        # The parent and health child must both honor the explicit manifest.
        with tempfile.TemporaryDirectory() as home:
            Path(home, '.gitconfig').write_text('[commit]\n    gpgsign = true\n')
            module = self.copy_pester(home)
            env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
            env.update(HOME=home, PSModulePath='')
            self.check_summary(self.invoke('-PesterManifest', str(module / 'Pester.psd1'), env=env))

    def check_summary(self, result):
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
        summary = json.loads(result.stdout)
        self.assertEqual((summary['code'], summary['exitStatus']), ('Success', 0))
        self.assertTrue(summary['python'])
        names = [suite['name'] for suite in summary['suites']]
        self.assertEqual(names, PIPELINE['files'] +
                         [PIPELINE['isolatedPester']] + [row['file'] for row in PIPELINE['python']])
        self.assertIn('CatalogQualityGates.test.py', names)
        self.assertIn('ScriptSharedLibrary.test.py', names)
        for key in ('passed', 'failed', 'skipped'):
            self.assertEqual(summary[key], sum(suite[key] for suite in summary['suites']))
        self.assertEqual(summary['failed'], 0)
        print(json.dumps(summary))
        for suite in summary['suites']:
            self.assertEqual(suite['exitStatus'], 0)
            if suite['name'] == PIPELINE['isolatedPester']:
                self.assertTrue(suite['discoveryOnly'])
                self.assertGreater(suite['skipped'], 0)
            else:
                self.assertGreater(suite['passed'], 0, suite['name'])


if __name__ == '__main__':
    unittest.main()
