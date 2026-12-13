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
SEAL_SCRIPT = SCRIPT.with_name("New-TokenForgeEvidenceManifest.py")
PROMOTE_SCRIPT = SCRIPT.with_name("Promote-TokenForgeEvidenceArchive.py")
PAYLOAD = b"synthetic evidence"


def record(name, data=PAYLOAD):
    return hashlib.sha256(data).hexdigest().encode() + b"  " + name + b"\n"


class ArchiveVerificationTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "private-archive"
        self.root.mkdir(mode=0o700)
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

    def seal(self, root=None, extra=()):
        return subprocess.run(
            [sys.executable, str(SEAL_SCRIPT), str(root or self.root), *extra],
            capture_output=True, timeout=5, check=False,
        )

    def assert_sealed(self, result, expected, count, size):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(self.manifest.read_bytes(), expected)
        self.assertEqual(self.manifest.stat().st_mode & 0o777, 0o600)
        pin = hashlib.sha256(expected).hexdigest()
        receipt = {"manifest_sha256": pin, "file_count": count, "bytes_verified": size}
        self.assertEqual(json.loads(result.stdout), receipt)
        verified = self.invoke(pin)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(json.loads(verified.stdout), receipt)

    def test_seal_gnu_byte_parity_and_round_trip(self):
        (self.root / "nested").mkdir()
        (self.root / "empty-directory").mkdir()
        names = [b"./nested/ \tname ", b"./back\\slash\nlf\rcr\xff",
                 b"./backz", b"./back\n", b"./-option", b"./nested/SHA256SUMS"]
        for name in names:
            with open(os.fsencode(self.root) + b"/" + name, "wb") as stream:
                stream.write(PAYLOAD)
        os.link(self.root / "-option", self.root / "hardlink")
        names.append(b"./hardlink")
        expected = subprocess.check_output(
            [b"sha256sum", b"--text", b"--", *sorted(names)], cwd=self.root,
        )
        self.assert_sealed(self.seal(), expected, len(names), len(PAYLOAD) * len(names))

    def test_seal_empty_inventory(self):
        (self.root / "empty-directory").mkdir()
        self.assert_sealed(self.seal(), b"", 0, 0)

    def test_seal_rejects_nonregular_entries_and_symlink_components(self):
        entry = self.root / "private-name"
        entry.symlink_to(self.root, target_is_directory=True)
        self.assert_failure(self.seal(), b"nonregular")
        entry.unlink()
        os.mkfifo(entry)
        self.assert_failure(self.seal(), b"nonregular")
        alias = self.root.parent / "alias"
        alias.symlink_to(self.root.parent, target_is_directory=True)
        self.assert_failure(self.seal(root=alias / self.root.name), b"could not read")
        self.assert_failure(self.seal(root=alias), b"could not read")
        self.assert_failure(self.seal(extra=("private-name",)), b"invalid arguments")
        self.assertEqual(list(self.root.iterdir()), [entry])

    def test_seal_requires_private_staging(self):
        self.root.chmod(0o755)
        self.assert_failure(self.seal(), b"permissions must be private")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_seal_preserves_existing_manifest_entries(self):
        self.manifest.write_bytes(PAYLOAD)
        identity = self.manifest.stat().st_ino
        self.assert_failure(self.seal(), b"already exists")
        self.assertEqual(self.manifest.read_bytes(), PAYLOAD)
        self.assertEqual(self.manifest.stat().st_ino, identity)
        self.manifest.unlink()
        self.manifest.symlink_to("private-name")
        self.assert_failure(self.seal(), b"already exists")
        self.assertEqual(os.readlink(self.manifest), "private-name")
        self.manifest.unlink()
        self.manifest.mkdir()
        self.assert_failure(self.seal(), b"already exists")
        self.assertEqual(list(self.root.iterdir()), [self.manifest])
        self.assertTrue(self.manifest.is_dir())

    def load_sealer(self):
        with patch.object(sys, "path", [str(SEAL_SCRIPT.parent), *sys.path]):
            return runpy.run_path(str(SEAL_SCRIPT))

    def test_seal_linux_pathname_boundary_and_historic_verification(self):
        components = ["d" * 255] * 15
        nested = self.root.joinpath(*components)
        nested.mkdir(parents=True)
        directory = os.open(nested, os.O_RDONLY | os.O_DIRECTORY)
        short_name = b"n" * 252 + b"\n"
        long_name = short_name + b"n"
        prefix = os.fsencode("./" + "/".join(components) + "/")
        try:
            with os.fdopen(os.open(short_name, os.O_WRONLY | os.O_CREAT, 0o600,
                                   dir_fd=directory), "wb") as stream:
                stream.write(PAYLOAD)
            self.assertEqual(len(prefix + short_name) + 1, 4096)
            expected = b"\\" + record(prefix + short_name.replace(b"\n", b"\\n"))
            self.assert_sealed(self.seal(), expected, 1, len(PAYLOAD))
            checked = subprocess.run(
                ["sha256sum", "--check", "--status", "SHA256SUMS"],
                cwd=self.root, capture_output=True, timeout=5, check=False,
            )
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.manifest.unlink()

            os.rename(short_name, long_name, src_dir_fd=directory, dst_dir_fd=directory)
            self.assert_failure(self.seal(), b"Linux GNU checksum limit")
            self.assertFalse(self.manifest.exists())
            historic = b"\\" + record(prefix + long_name.replace(b"\n", b"\\n"))
            verified = self.pinned(historic)
            self.assertEqual(verified.returncode, 0, verified.stderr)
        finally:
            os.close(directory)

    def test_seal_closes_unnamed_descriptor_when_fdopen_fails(self):
        module = self.load_sealer()
        with patch.object(os, "fdopen", side_effect=OSError("stream unavailable")) as fdopen:
            with self.assertRaisesRegex(OSError, "stream unavailable"):
                module["seal"](str(self.root))
        fdopen.assert_called_once()
        fd = fdopen.call_args.args[0]
        fdopen.assert_called_once_with(fd, "wb", closefd=False)
        with self.assertRaises(OSError):
            os.fstat(fd)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_seal_atomic_collision_and_unnamed_file_cleanup(self):
        module = self.load_sealer()
        entry = self.root / "private-name"
        entry.write_bytes(PAYLOAD)
        real_link = os.link
        temporary_fds = []

        def competing_link(source, destination, **kwargs):
            # Inject the winner at publication, after staging and before linkat.
            self.assertEqual(list(self.root.iterdir()), [entry])
            temporary_fds.append(int(source.rsplit("/", 1)[1]))
            self.assertEqual(Path(source).read_bytes(), record(b"./private-name"))
            self.manifest.write_bytes(b"winner")
            real_link(source, destination, **kwargs)

        with patch.object(os, "link", side_effect=competing_link):
            with self.assertRaisesRegex(module["archive"].VerificationError, "already exists"):
                module["seal"](str(self.root))
        self.assertEqual(self.manifest.read_bytes(), b"winner")
        self.assertCountEqual(self.root.iterdir(), [entry, self.manifest])
        self.assertEqual(len(temporary_fds), 1)
        with self.assertRaises(OSError):
            os.fstat(temporary_fds[0])

    def test_seal_manifest_size_boundary_counts_encoded_bytes(self):
        module = self.load_sealer()
        entry = self.root / "private-name\n"
        entry.write_bytes(PAYLOAD)
        expected = b"\\" + record(b"./private-name\\n")
        with patch.object(module["archive"], "MANIFEST_LIMIT", len(expected) - 1):
            with self.assertRaisesRegex(module["archive"].VerificationError, "16 MiB"):
                module["seal"](str(self.root))
        self.assertEqual(list(self.root.iterdir()), [entry])
        with patch.object(module["archive"], "MANIFEST_LIMIT", len(expected)):
            module["seal"](str(self.root))
        self.assertEqual(self.manifest.read_bytes(), expected)

    def staged(self):
        (self.root / "private-name").write_bytes(PAYLOAD)
        result = self.seal()
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["manifest_sha256"]

    def promote(self, pin, name="final", root=None):
        return subprocess.run(
            [sys.executable, str(PROMOTE_SCRIPT), str(root or self.root),
             "--manifest-sha256", pin, "--name", name],
            capture_output=True, timeout=5, check=False,
        )

    def load_promoter(self):
        with patch.object(sys, "path", [str(PROMOTE_SCRIPT.parent), *sys.path]):
            return runpy.run_path(str(PROMOTE_SCRIPT))

    def test_promote_preserves_directory_and_pinned_bytes(self):
        pin = self.staged()
        original = self.root.stat()
        manifest = self.manifest.read_bytes()
        result = self.promote(pin.upper())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout), {"manifest_sha256": pin, "name": "final"})
        final = self.root.with_name("final")
        self.assertFalse(self.root.exists())
        self.assertTrue(os.path.samestat(original, final.stat()))
        self.assertEqual(final.stat().st_mode, original.st_mode)
        self.assertEqual((final / "SHA256SUMS").read_bytes(), manifest)
        self.assertEqual((final / "private-name").read_bytes(), PAYLOAD)
        self.assertEqual(self.invoke(pin, root=final).returncode, 0)

    def test_promote_rejects_bad_pin_and_tampering(self):
        pin = self.staged()
        self.assert_failure(self.promote("0" * 64), b"does not match")
        self.assertEqual((self.root / "private-name").read_bytes(), PAYLOAD)
        (self.root / "private-name").write_bytes(b"changed")
        self.assert_failure(self.promote(pin), b"checksum mismatch")
        self.assertEqual((self.root / "private-name").read_bytes(), b"changed")
        self.assertEqual(list(self.root.parent.iterdir()), [self.root])

    def test_promote_requires_private_real_stage_and_fresh_basename(self):
        pin = self.staged()
        for name in ("", ".", "..", "some/final", "/final", self.root.name):
            with self.subTest(name=name):
                self.assert_failure(self.promote(pin, name), b"fresh sibling basename")
        alias = self.root.with_name("alias")
        alias.symlink_to(self.root, target_is_directory=True)
        parent_alias = self.root.with_name("parent-alias")
        parent_alias.symlink_to(self.root.parent, target_is_directory=True)
        for path in (alias, parent_alias / self.root.name):
            self.assert_failure(self.promote(pin, root=path), b"could not read")
        self.root.chmod(0o755)
        self.assert_failure(self.promote(pin), b"permissions must be private")
        self.assertCountEqual(self.root.parent.iterdir(), [self.root, alias, parent_alias])

    def test_promote_preserves_existing_destination_entries(self):
        pin = self.staged()
        final = self.root.with_name("final")
        for create in (final.mkdir, lambda: final.write_bytes(b"winner"),
                       lambda: final.symlink_to("missing")):
            create()
            original = final.lstat()
            self.assert_failure(self.promote(pin), b"destination already exists")
            self.assertTrue(os.path.samestat(original, final.lstat()))
            self.assertTrue(self.manifest.is_file())
            if final.is_dir():
                final.rmdir()
            else:
                final.unlink()

    def test_promote_destination_race(self):
        pin = self.staged()
        module = self.load_promoter()
        promote = module["promote"]
        final = self.root.with_name("final")

        def competing_rename(parent, source, name):
            final.write_bytes(b"winner")
            module["rename_noreplace"](parent, source, name)

        with patch.dict(promote.__globals__, rename_noreplace=competing_rename):
            with self.assertRaises(FileExistsError):
                promote(str(self.root), pin, final.name)
        self.assertEqual(final.read_bytes(), b"winner")
        self.assertTrue(self.manifest.is_file())

    def test_promote_rejects_replaced_source_after_verification(self):
        pin = self.staged()
        module = self.load_promoter()
        archive = module["archive"]
        verify = archive.verify_open_directory
        original = self.root.with_name("original")

        def replace_source(directory, pin):
            result = verify(directory, pin)
            self.root.rename(original)
            self.root.mkdir(mode=0o700)
            return result

        with patch.object(archive, "verify_open_directory", replace_source):
            with self.assertRaisesRegex(archive.VerificationError, "identity changed"):
                module["promote"](str(self.root), pin, "final")
        self.assertTrue((original / "SHA256SUMS").is_file())
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertFalse(self.root.with_name("final").exists())

    def test_promote_stays_anchored_to_open_parent(self):
        parent = self.root.with_name("parent")
        parent.mkdir()
        self.root = self.root.rename(parent / self.root.name)
        self.manifest = self.root / "SHA256SUMS"
        pin = self.staged()
        module = self.load_promoter()
        archive = module["archive"]
        verify = archive.verify_open_directory
        moved_parent = parent.with_name("moved-parent")

        def move_parent(directory, pin):
            parent.rename(moved_parent)
            parent.mkdir()
            self.root.mkdir(mode=0o700)
            return verify(directory, pin)

        with patch.object(archive, "verify_open_directory", move_parent):
            module["promote"](str(self.root), pin, "final")
        self.assertEqual(list(parent.iterdir()), [self.root])
        self.assertEqual((moved_parent / "final" / "private-name").read_bytes(), PAYLOAD)
        self.assertFalse((moved_parent / self.root.name).exists())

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
