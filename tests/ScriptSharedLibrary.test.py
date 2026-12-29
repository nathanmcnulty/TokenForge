"""Exercise the shared helpers and catalog import boundaries directly."""

import ast
from contextlib import redirect_stderr
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
from tokenforge_lib import catalog_quality, fs_safe, json_io


class SharedLibraryTests(unittest.TestCase):
    def test_no_dynamic_imports_of_sibling_commands(self):
        commands = {path.stem for path in SCRIPTS.glob('*-*.py')}
        for path in SCRIPTS.rglob('*.py'):
            tree = ast.parse(path.read_bytes(), filename=str(path))
            for call in ast.walk(tree):
                if not isinstance(call, ast.Call):
                    continue
                function = call.func
                name = getattr(function, 'attr', getattr(function, 'id', None))
                if name not in {'import_module', '__import__', 'run_path', 'spec_from_file_location', 'load_script'}:
                    continue
                for arg in ast.walk(call):
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        self.assertNotIn(Path(arg.value).stem, commands, f'{path.name}:{call.lineno}')

    def test_shared_modules_load_without_command_entry_points(self):
        subprocess.run([sys.executable, '-IB', '-c', """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from tokenforge_lib import catalog_diff, catalog_quality, signin_reports
commands = {p.stem for p in Path(sys.argv[1]).glob('*-*.py')}
assert not commands.intersection(sys.modules), commands.intersection(sys.modules)
""", str(SCRIPTS)], check=True)

    def test_isolated_public_canary_uses_the_shared_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            staged = Path(tmp, 'staged')
            command = [sys.executable, '-I', '-B', SCRIPTS / 'New-TokenForgePublicCanary.py']
            env = dict(os.environ, GITHUB_SHA='a' * 40, GITHUB_RUN_ID='17', GITHUB_RUN_ATTEMPT='2')
            subprocess.run([*command, staged], env=env, cwd=tmp, check=True)
            fixture = SCRIPTS.parent / 'tests/fixtures/publication'
            self.assertEqual({p.name for p in staged.iterdir()},
                             {p.name for p in (fixture / 'public-canary').iterdir()})
            manifest = json.loads((staged / 'manifest.json').read_bytes())
            self.assertEqual(manifest['SourceCommit'], env['GITHUB_SHA'])
            self.assertEqual(manifest['ProducerRunId'], '17')
            self.assertEqual(manifest['ProducerAttempt'], '2')

    def test_strict_json_and_content_pins(self):
        for raw in (b'{"a":{"x":1,"x":2}}', b'[NaN]', b'[Infinity]', b'[-Infinity]'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                json_io.decode_json(raw)
        self.assertEqual(json_io.digest({'b': 'é', 'a': True}),
                         json_io.sha256_bytes('{"a":true,"b":"é"}'.encode()))
        self.assertTrue(json_io.is_commit('a' * 40))
        self.assertTrue(json_io.is_sha256('a' * 64))
        self.assertFalse(json_io.is_commit('a' * 40 + '\n'))
        self.assertFalse(json_io.is_sha256('A' * 64))
        self.assertEqual(catalog_quality.expand_as_of('2026-12-29'), '2026-12-29T23:59:59.9999999Z')

    def test_redacted_parser(self):
        with redirect_stderr(StringIO()) as err, self.assertRaises(SystemExit) as stopped:
            json_io.RedactedArgumentParser().parse_args(['--private'])
        self.assertEqual(stopped.exception.code, 2)
        self.assertEqual(err.getvalue(), json_io.RedactedArgumentParser.error_message)

    def test_atomic_json_and_nofollow(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / 'target'
            target.write_text('untouched')
            (root / 'status.json').symlink_to(target)
            (root / 'alias').symlink_to(root, target_is_directory=True)
            with self.assertRaises(ValueError), fs_safe.open_dir_nofollow(root) as fd:
                fs_safe.single_file_info(fd, 'status.json')
            with self.assertRaises(OSError), fs_safe.open_dir_nofollow(root / 'alias'):
                self.fail('Opened a symlink to a directory')
            with fs_safe.open_dir_nofollow(root) as fd:
                fs_safe.atomic_replace_json(fd, 'status.json', {'valid': True})
            status = root / 'status.json'
            self.assertEqual(status.read_bytes(), b'{"valid":true}\n')
            self.assertEqual(target.read_text(), 'untouched')
            self.assertEqual(status.stat().st_mode & 0o777, 0o600)


if __name__ == '__main__':
    unittest.main()
