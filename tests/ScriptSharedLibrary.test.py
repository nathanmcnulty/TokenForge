"""Exercise the shared helpers and catalog import boundaries directly."""

from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
from tokenforge_lib import catalog_quality, fs_safe, json_io


class SharedLibraryTests(unittest.TestCase):
    def test_quality_modules_load_without_a_publisher_and_share_one_instance(self):
        subprocess.run([sys.executable, '-IB', '-c', """
import sys
sys.path.insert(0, sys.argv[1])
from importlib import import_module
from tokenforge_lib.json_io import load_script

name = 'Publish-TokenForgePublicCatalog'
load_script('Test-TokenForgeCatalogQuality')
load_script('Report-TokenForgeCatalogEvidenceQuality')
assert name not in sys.modules
publisher = load_script(name + '.py')
assert load_script(name) is import_module(name) is sys.modules[name] is publisher
assert load_script('Stage-TokenForgePublicCatalogUpdate').publisher is publisher
assert load_script('Invoke-TokenForgeLabCatalogPublication').publisher is publisher
assert load_script('Invoke-TokenForgePublicCatalogIngestion').publisher is publisher
""", str(SCRIPTS)], check=True)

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
            self.assertEqual(json_io.read_json_file(status), {'valid': True})
            self.assertEqual(json_io.sha256_file(status), json_io.sha256_bytes(b'{"valid":true}\n'))
            self.assertEqual(target.read_text(), 'untouched')
            self.assertEqual(status.stat().st_mode & 0o777, 0o600)


if __name__ == '__main__':
    unittest.main()
