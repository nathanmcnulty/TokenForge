#!/usr/bin/env python3

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/Verify-TokenForgeEvidenceArchive.py"
PAYLOAD = b"synthetic evidence"


def record(name, data=PAYLOAD):
    return hashlib.sha256(data).hexdigest().encode() + b"  " + name + b"\n"


class ArchiveVerificationTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "private-archive"
        self.root.mkdir()
        self.manifest = self.root / "SHA256SUMS"

    def invoke(self, pin, root=None, extra=()):
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(root or self.root), "--manifest-sha256", pin, *extra],
            capture_output=True, timeout=5, check=False,
        )

    def pinned(self, data, root=None):
        self.manifest.write_bytes(data)
        return self.invoke(hashlib.sha256(data).hexdigest(), root)

    def assert_failure(self, result, reason):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(reason, result.stderr)
        for private in (b"private-archive", b"private-name", PAYLOAD):
            self.assertNotIn(private, result.stderr)

    def test_gnu_generated_text_and_binary_records(self):
        (self.root / "nested").mkdir()
        (self.root / "empty-directory").mkdir()
        for binary in (False, True):
            names = [b"./nested/ \tname ", b"back\\slash\nlf\rcr\xff"]
            for name in names:
                with open(os.fsencode(self.root) + b"/" + name, "wb") as stream:
                    stream.write(PAYLOAD)
            manifest = subprocess.check_output(
                [b"sha256sum", b"--binary" if binary else b"--text", b"--", *names],
                cwd=self.root,
            )
            with self.subTest(binary=binary):
                result = self.pinned(manifest)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, b"")
                self.assertEqual(json.loads(result.stdout), {
                    "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
                    "file_count": len(names),
                    "bytes_verified": len(PAYLOAD) * len(names),
                })

    def test_pin_checked_before_manifest_parsing(self):
        self.manifest.write_bytes(b"private-name invalid manifest\n")
        self.assert_failure(self.invoke("0" * 64), b"does not match")
        self.assert_failure(self.invoke("private-name"), b"64 hex digits")
        self.assert_failure(self.invoke("0" * 64, extra=("private-name",)), b"invalid arguments")

    def test_rejects_invalid_manifest_paths_and_records(self):
        for name in (
            b"/private-name", b"../private-name", b"./../private-name", b"x/../private-name",
            b"x/./private-name", b"x//private-name", b"././private-name", b"x/",
            b"private-name\x00", b"private-name\r", b"private-name\\", b"SHA256SUMS",
            b"./SHA256SUMS",
        ):
            with self.subTest(name=name):
                self.assert_failure(self.pinned(record(name)), b"manifest")
        for data in (
            record(b"private-name") + record(b"./private-name"),
            record(b"private-name").rstrip(b"\n"),
            b"\\" + record(b"private-name\\q"),
            b"\\" + record(b"private-name\\"),
            b"\n",
        ):
            with self.subTest(data=data):
                self.assert_failure(self.pinned(data), b"manifest")

    def test_inventory_and_checksum_failures(self):
        name = self.root / "private-name"
        self.assert_failure(self.pinned(record(b"private-name")), b"missing a listed file")
        name.write_bytes(b"changed")
        self.assert_failure(self.pinned(record(b"private-name")), b"checksum mismatch")
        name.write_bytes(PAYLOAD)
        nested = self.root / "nested"
        nested.mkdir()
        (nested / "private-name").write_bytes(PAYLOAD)
        self.assert_failure(self.pinned(record(b"private-name")), b"unlisted file")

    def test_symlinks_and_nonregular_entries(self):
        entry = self.root / "private-name"
        entry.symlink_to(self.root, target_is_directory=True)
        self.assert_failure(self.pinned(b""), b"nonregular")
        entry.unlink()
        os.mkfifo(entry)
        self.assert_failure(self.pinned(record(b"private-name")), b"nonregular")
        entry.unlink()
        entry.symlink_to(self.manifest)
        self.assert_failure(self.pinned(record(b"private-name")), b"nonregular")
        self.manifest.unlink()
        self.manifest.symlink_to(entry)
        self.assert_failure(self.invoke("0" * 64), b"nonregular")
        self.manifest.unlink()
        alias = self.root.parent / "alias"
        alias.symlink_to(self.root.parent, target_is_directory=True)
        self.assert_failure(self.pinned(b"", root=alias / self.root.name), b"could not read")
        self.assert_failure(self.pinned(b"", root=alias), b"could not read")

    def test_manifest_hard_link_is_rejected(self):
        data = record(b"private-name")
        self.manifest.write_bytes(data)
        os.link(self.manifest, self.root / "private-name")
        self.assert_failure(self.invoke(hashlib.sha256(data).hexdigest()), b"alias of itself")

    def test_manifest_bound_and_empty_archive(self):
        with self.manifest.open("wb") as stream:
            stream.truncate(16 * 1024 * 1024 + 1)
        self.assert_failure(self.invoke("0" * 64), b"16 MiB")
        (self.root / "empty").mkdir()
        result = self.pinned(b"")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["file_count"], 0)
        self.assertEqual(json.loads(result.stdout)["bytes_verified"], 0)

    def test_sparse_payload(self):
        size = 2 * 1024 * 1024 + 1
        with (self.root / "private-name").open("wb") as stream:
            stream.truncate(size)
        result = self.pinned(record(b"private-name", b"\0" * size))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["bytes_verified"], size)

    def test_growing_payload_cannot_extend_read(self):
        module = runpy.run_path(str(SCRIPT))
        path = self.root / "private-name"
        path.write_bytes(PAYLOAD)
        data = record(b"private-name")
        self.manifest.write_bytes(data)
        reads = []

        class GrowingStream:
            def __init__(self, stream):
                self.stream = stream

            def read(self, size):
                reads.append(size)
                with path.open("ab") as append:
                    append.write(PAYLOAD)
                return self.stream.read(size)

            def fileno(self):
                return self.stream.fileno()

        @contextmanager
        def growing_file(directory, name):
            with module["regular_file"](directory, name) as (stream, metadata):
                yield (GrowingStream(stream) if name == b"private-name" else stream), metadata

        verify = module["verify"]
        with patch.dict(verify.__globals__, regular_file=growing_file):
            with self.assertRaisesRegex(module["VerificationError"], "size changed"):
                verify(str(self.root), hashlib.sha256(data).hexdigest())
        self.assertEqual(reads, [len(PAYLOAD)])


if __name__ == "__main__":
    unittest.main()
