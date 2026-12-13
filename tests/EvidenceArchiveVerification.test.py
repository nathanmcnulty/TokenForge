#!/usr/bin/env python3

from contextlib import contextmanager, redirect_stderr, redirect_stdout
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/Verify-TokenForgeEvidenceArchive.py"
SEAL_SCRIPT = SCRIPT.with_name("New-TokenForgeEvidenceManifest.py")
PROMOTE_SCRIPT = SCRIPT.with_name("Promote-TokenForgeEvidenceArchive.py")
RESTORE_SCRIPT = SCRIPT.with_name("Restore-TokenForgeEvidenceArchive.py")
INVENTORY_SCRIPT = SCRIPT.with_name("Verify-TokenForgeEvidenceInventory.py")
DRAFT_SCRIPT = SCRIPT.with_name("New-TokenForgeEvidenceInventory.py")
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
        normal = self.seal()
        self.assert_sealed(normal, expected, len(names), len(PAYLOAD) * len(names))
        module = self.load_sealer()
        siblings = list(self.root.parent.iterdir())
        real_link = os.link
        real_stat = os.stat

        for failure in ("open", "link", "proc", "flag"):
            with self.subTest(failure=failure):
                self.manifest.unlink()

                def link(source, destination, **kwargs):
                    if isinstance(source, str) and source.startswith("/proc/self/fd/"):
                        if failure == "link":
                            raise OSError(errno.ENOSYS, "unnamed link unavailable")
                        if failure == "proc":
                            raise FileNotFoundError(errno.ENOENT, "proc unavailable")
                        self.fail("unexpected unnamed publication")
                    self.assertTrue(os.path.samestat(os.fstat(kwargs["dst_dir_fd"]), self.root.stat()))
                    self.assertEqual(os.fstat(kwargs["src_dir_fd"]).st_mode & 0o777, 0o700)
                    self.assertFalse(self.manifest.exists())
                    real_link(source, destination, **kwargs)

                def stat(path, *args, **kwargs):
                    if failure == "proc" and isinstance(path, str) and path.startswith("/proc/self/fd/"):
                        raise FileNotFoundError(errno.ENOENT, "proc unavailable")
                    return real_stat(path, *args, **kwargs)

                with self.mock_unnamed_open(errno.EOPNOTSUPP if failure == "open" else None), \
                        patch.object(os, "O_TMPFILE", 0 if failure == "flag" else os.O_TMPFILE), \
                        patch.object(os, "link", side_effect=link), patch.object(os, "stat", side_effect=stat):
                    self.assertEqual(module["seal"](str(self.root)), json.loads(normal.stdout))
                self.assertEqual(self.manifest.read_bytes(), expected)
                self.assertEqual(self.manifest.stat().st_mode & 0o777, 0o600)
                self.assertEqual(self.manifest.stat().st_nlink, 1)
                self.assertCountEqual(self.root.parent.iterdir(), siblings)

    def mock_unnamed_open(self, failure):
        real_open = os.open
        unnamed = os.O_TMPFILE

        def open_file(path, flags, *args, **kwargs):
            if failure is not None and flags & unnamed == unnamed:
                raise OSError(failure, "unnamed open failed")
            return real_open(path, flags, *args, **kwargs)

        return patch.object(os, "open", side_effect=open_file)

    def test_seal_fallback_never_replaces_or_retries_a_destination(self):
        module = self.load_sealer()
        real_link = os.link
        siblings = list(self.root.parent.iterdir())

        def competing_link(source, destination, **kwargs):
            self.manifest.write_bytes(b"winner")
            real_link(source, destination, **kwargs)

        with self.mock_unnamed_open(errno.EINVAL), patch.object(os, "link", side_effect=competing_link) as link:
            with self.assertRaisesRegex(module["archive"].VerificationError, "already exists"):
                module["seal"](str(self.root))
            self.assertEqual(self.manifest.read_bytes(), b"winner")
            with self.assertRaisesRegex(module["archive"].VerificationError, "already exists"):
                module["seal"](str(self.root))
            link.assert_called_once()
        self.assertCountEqual(self.root.parent.iterdir(), siblings)

    def test_seal_storage_errors_do_not_trigger_fallback(self):
        module = self.load_sealer()
        with patch.object(os, "mkdir") as mkdir:
            with self.mock_unnamed_open(errno.ENOSPC):
                with self.assertRaises(OSError) as failure:
                    module["seal"](str(self.root))
                self.assertEqual(failure.exception.errno, errno.ENOSPC)
            for operation, error in (("fsync", errno.EOPNOTSUPP), ("link", errno.EIO),
                                     ("link", errno.ENOENT)):
                with self.subTest(operation=operation, error=error):
                    with patch.object(os, operation, side_effect=OSError(error, "publication failed")):
                        with self.assertRaises(OSError) as failure:
                            module["seal"](str(self.root))
                        self.assertEqual(failure.exception.errno, error)
            mkdir.assert_not_called()
        self.assertFalse(self.manifest.exists())

    def test_seal_fallback_rejects_parent_alias_inside_payload(self):
        module = self.load_sealer()
        descendant = self.root / "nested"
        descendant.mkdir()
        real_open = os.open

        def open_file(path, flags, *args, **kwargs):
            if flags & os.O_TMPFILE == os.O_TMPFILE:
                raise OSError(errno.EOPNOTSUPP, "unnamed open unavailable")
            if path == b"..":
                return real_open(descendant, flags)
            return real_open(path, flags, *args, **kwargs)

        with patch.object(os, "open", side_effect=open_file), patch.object(os, "mkdir") as mkdir:
            with self.assertRaisesRegex(module["archive"].VerificationError, "outside the source archive"):
                module["seal"](str(self.root))
            mkdir.assert_not_called()
        self.assertFalse(self.manifest.exists())
        self.assertEqual(list(descendant.iterdir()), [])

    def test_seal_cli_fallback_handles_restrictive_umask(self):
        module = self.load_sealer()
        previous = os.umask(0o777)
        try:
            stdout = io.StringIO()
            with self.mock_unnamed_open(errno.EOPNOTSUPP), redirect_stdout(stdout), \
                    patch.object(sys, "argv", [str(SEAL_SCRIPT), str(self.root)]):
                self.assertEqual(module["main"](), 0)
            self.assertEqual(json.loads(stdout.getvalue())["file_count"], 0)
            self.assertEqual(self.manifest.stat().st_mode & 0o777, 0o600)
        finally:
            os.umask(previous)

    def test_seal_fallback_storage_failure_cleans_scratch_without_a_receipt(self):
        module = self.load_sealer()
        siblings = list(self.root.parent.iterdir())
        previous = os.umask(0o077)
        try:
            stdout = io.StringIO()
            stderr = io.StringIO()
            with self.mock_unnamed_open(errno.EOPNOTSUPP), redirect_stdout(stdout), redirect_stderr(stderr), \
                    patch.object(os, "fsync", side_effect=OSError(errno.ENOSPC, "scratch full")), \
                    patch.object(os, "link") as link, patch.object(sys, "argv", [str(SEAL_SCRIPT), str(self.root)]):
                self.assertEqual(module["main"](), 1)
                link.assert_not_called()
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("could not read staging or install the manifest", stderr.getvalue())
        finally:
            os.umask(previous)
        self.assertFalse(self.manifest.exists())
        self.assertCountEqual(self.root.parent.iterdir(), siblings)

    def test_seal_fallback_cleans_entries_when_initial_identity_read_fails(self):
        module = self.load_sealer()
        siblings = list(self.root.parent.iterdir())
        real_stat = os.stat
        real_fstat = os.fstat
        real_rmdir = os.rmdir
        original = OSError(errno.EIO, "scratch identity unavailable")

        for operation in ("stat", "fstat"):
            for cleanup_error in (False, True):
                with self.subTest(operation=operation, cleanup_error=cleanup_error):
                    failed_reads = []

                    def stat_entry(path, *args, **kwargs):
                        if operation == "stat" and isinstance(path, str) and path.startswith(".tokenforge-manifest-"):
                            failed_reads.append(path)
                            raise original
                        return real_stat(path, *args, **kwargs)

                    def fstat_entry(fd):
                        metadata = real_fstat(fd)
                        if operation == "fstat" and stat.S_ISREG(metadata.st_mode):
                            failed_reads.append(fd)
                            raise original
                        return metadata

                    def rmdir_entry(path, *, dir_fd):
                        real_rmdir(path, dir_fd=dir_fd)
                        if cleanup_error:
                            raise OSError(errno.EPERM, "cleanup error")

                    with self.mock_unnamed_open(errno.EOPNOTSUPP), \
                            patch.object(os, "stat", side_effect=stat_entry), \
                            patch.object(os, "fstat", side_effect=fstat_entry), \
                            patch.object(os, "rmdir", side_effect=rmdir_entry) as rmdir, \
                            patch.object(os, "link") as link:
                        with self.assertRaises(OSError) as failure:
                            module["seal"](str(self.root))
                        self.assertIs(failure.exception, original)
                        rmdir.assert_called_once()
                        link.assert_not_called()
                    self.assertEqual(len(failed_reads), 1)
                    if operation == "fstat":
                        with self.assertRaises(OSError) as closed:
                            real_fstat(failed_reads[0])
                        self.assertEqual(closed.exception.errno, errno.EBADF)
                    self.assertFalse(self.manifest.exists())
                    self.assertCountEqual(self.root.parent.iterdir(), siblings)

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

    def restore_archive(self, pin, output=None, source=None, umask=0o077):
        return subprocess.run(
            [sys.executable, str(RESTORE_SCRIPT), str(source or self.root),
             str(output or self.root.with_name("restored")), "--manifest-sha256", pin],
            capture_output=True, timeout=5, check=False, umask=umask,
        )

    def test_restore_exact_bytes_permissions_and_verify_parity(self):
        (self.root / "nested").mkdir()
        (self.root / "empty-directory").mkdir()
        text_name = b"nested/ \tname "
        binary_name = b"./back\\slash\nlf\rcr\xff"
        names = {text_name: b"", binary_name: PAYLOAD * 100_000}
        for name, content in names.items():
            with open(os.fsencode(self.root) + b"/" + name, "wb") as stream:
                stream.write(content)
        data = b"".join(
            subprocess.check_output([b"sha256sum", mode, b"--", name], cwd=self.root)
            for mode, name in ((b"--text", text_name), (b"--binary", binary_name))
        )
        self.manifest.write_bytes(data)
        self.manifest.chmod(0o644)
        pin = hashlib.sha256(data).hexdigest()
        output = self.root.with_name("restored")
        restored = self.restore_archive(pin.upper(), umask=0o777)
        self.assertEqual(restored.returncode, 0, restored.stderr)
        self.assertEqual(restored.stderr, b"")
        verified = self.invoke(pin, root=output)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(json.loads(restored.stdout), json.loads(verified.stdout))
        self.assertEqual((output / "SHA256SUMS").read_bytes(), data)
        self.assertEqual(self.manifest.read_bytes(), data)
        self.assertEqual(self.manifest.stat().st_mode & 0o7777, 0o644)
        self.assertTrue((self.root / "empty-directory").is_dir())
        self.assertFalse((output / "empty-directory").exists())
        for directory in (output, output / "nested"):
            self.assertEqual(directory.stat().st_mode & 0o7777, 0o700)
        self.assertEqual((output / "SHA256SUMS").stat().st_mode & 0o7777, 0o600)
        for name, content in names.items():
            source_path = os.fsencode(self.root) + b"/" + name
            output_path = os.fsencode(output) + b"/" + name
            with open(output_path, "rb") as copied, open(source_path, "rb") as source:
                self.assertEqual(copied.read(), content)
                self.assertEqual(source.read(), content)
                self.assertFalse(os.path.samestat(os.fstat(copied.fileno()), os.fstat(source.fileno())))
                self.assertEqual(os.fstat(copied.fileno()).st_mode & 0o7777, 0o600)
        self.assertCountEqual(self.root.parent.iterdir(), [self.root, output])

    def test_restore_descriptor_relative_long_path(self):
        components = [b"x" * 250] * 17
        directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for name in components:
                os.mkdir(name, dir_fd=directory)
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=directory)
                os.close(directory)
                directory = child
            with open(b"private-name", "wb",
                      opener=lambda name, flags: os.open(name, flags, dir_fd=directory)) as stream:
                stream.write(PAYLOAD)
        finally:
            os.close(directory)
        data = record(b"/".join([*components, b"private-name"]))
        self.manifest.write_bytes(data)
        pin = hashlib.sha256(data).hexdigest()
        result = self.restore_archive(pin)
        self.assertEqual(result.returncode, 0, result.stderr)
        verified = self.invoke(pin, root=self.root.with_name("restored"))
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(result.stdout, verified.stdout)

    def test_restore_refusals_leave_source_and_remove_scratch(self):
        payload = self.root / "private-name"
        data = record(b"private-name")
        self.manifest.write_bytes(data)
        pin = hashlib.sha256(data).hexdigest()
        payload.write_bytes(b"changed")
        self.assert_failure(self.restore_archive("0" * 64), b"does not match")
        self.assert_failure(self.restore_archive(pin), b"checksum mismatch")
        self.assertEqual(payload.read_bytes(), b"changed")
        payload.unlink()
        self.assert_failure(self.restore_archive(pin), b"missing a listed file")
        payload.symlink_to(self.manifest)
        self.assert_failure(self.restore_archive(pin), b"nonregular")
        payload.unlink()
        os.mkfifo(payload)
        self.assert_failure(self.restore_archive(pin), b"nonregular")
        payload.unlink()
        os.link(self.manifest, payload)
        self.assert_failure(self.restore_archive(pin), b"alias of itself")
        self.assertTrue(payload.samefile(self.manifest))
        self.assertEqual(self.manifest.read_bytes(), data)
        self.assertCountEqual(self.root.parent.iterdir(), [self.root])

    def test_restore_output_parent_validation_and_existing_entries(self):
        self.manifest.write_bytes(b"")
        pin = hashlib.sha256(b"").hexdigest()
        child = self.root / "child"
        child.mkdir()
        unused = self.root.with_name("unused")
        unused.mkdir()
        before = (self.root.stat(), child.stat())
        for output in (self.root / "restored", child / "restored",
                       unused / ".." / self.root.name / "restored"):
            self.assert_failure(self.restore_archive(pin, output=output), b"outside the source")
        for path, metadata in zip((self.root, child), before):
            self.assertEqual(path.stat().st_mtime_ns, metadata.st_mtime_ns)
            self.assertEqual(path.stat().st_ctime_ns, metadata.st_ctime_ns)
        self.assertCountEqual(self.root.iterdir(), [self.manifest, child])
        self.assertEqual(list(child.iterdir()), [])
        alias = self.root.with_name("alias")
        alias.symlink_to(child, target_is_directory=True)
        self.assert_failure(self.restore_archive(pin, output=alias / "restored"), b"could not")
        final = self.root.with_name("restored")
        for create in (final.mkdir, lambda: final.write_bytes(b"winner"),
                       lambda: final.symlink_to("missing")):
            create()
            before = final.lstat()
            self.assert_failure(self.restore_archive(pin), b"already exists")
            self.assertTrue(os.path.samestat(before, final.lstat()))
            if final.is_dir():
                final.rmdir()
            else:
                final.unlink()
        self.assertCountEqual(self.root.parent.iterdir(), [self.root, alias, unused])

    def test_restore_rejects_bind_mount_alias_before_any_mkdir(self):
        child = self.root / "child"
        child.mkdir()
        self.manifest.write_bytes(b"")
        pin = hashlib.sha256(b"").hexdigest()
        child_identity = child.stat()
        open_entry = os.open
        with patch.object(sys, "path", [str(SCRIPT.parent), *sys.path]):
            module = runpy.run_path(str(RESTORE_SCRIPT))

        def open_with_mount_boundary(path, flags, mode=0o777, *, dir_fd=None):
            # A bind mount opens the same directory inode, but ".." from
            # its root reaches the mount point's parent outside the source.
            if path == ".." and dir_fd is not None and os.path.samestat(
                os.fstat(dir_fd), child_identity
            ):
                return open_entry(self.root.parent, flags, mode)
            return open_entry(path, flags, mode, dir_fd=dir_fd)

        with patch.object(os, "open", side_effect=open_with_mount_boundary), \
                patch.object(os, "mkdir") as mkdir:
            with self.assertRaisesRegex(module["archive"].VerificationError, "outside the source"):
                module["restore"](str(self.root), pin, str(child / "restored"))
            mkdir.assert_not_called()
        self.assertEqual(list(child.iterdir()), [])

    def test_restore_destination_race_cleans_populated_stage(self):
        directory = self.root / "nested"
        directory.mkdir()
        (directory / "private-name").write_bytes(PAYLOAD)
        data = record(b"nested/private-name")
        self.manifest.write_bytes(data)
        pin = hashlib.sha256(data).hexdigest()
        with patch.object(sys, "path", [str(SCRIPT.parent), *sys.path]):
            module = runpy.run_path(str(RESTORE_SCRIPT))
        promotion = module["promotion"]
        rename = promotion.rename_noreplace
        final = self.root.with_name("restored")

        def competing_rename(parent, source, name):
            final.write_bytes(b"winner")
            rename(parent, source, name)

        with patch.object(promotion, "rename_noreplace", competing_rename):
            with self.assertRaises(FileExistsError):
                module["restore"](str(self.root), pin, str(final))
        self.assertEqual(final.read_bytes(), b"winner")
        self.assertEqual((directory / "private-name").read_bytes(), PAYLOAD)
        self.assertCountEqual(self.root.parent.iterdir(), [self.root, final])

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


class EvidenceInventoryTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        parent = Path(temporary.name)
        self.root = parent / "private-root"
        self.root.mkdir()
        self.snapshot = parent / "private-snapshot.json"
        self.data = {
            "format": "TokenForgeEvidenceIndexPinSnapshot",
            "schemaVersion": 1,
            "sourceIndex": "fictional evidence index",
            "sourceIndexChecksum": "a" * 64,
            "sourceIndexSha256": "b" * 64,
            "archives": [self.make_archive("private-first"), self.make_archive("private-last")],
        }

    def make_archive(self, name):
        path = self.root / name
        path.mkdir()
        with open(os.fsencode(path) + b"/odd\\name\n\xff", "wb") as stream:
            stream.write(PAYLOAD)
        manifest = b"\\" + record(b"odd\\\\name\\n\xff")
        (path / "SHA256SUMS").write_bytes(manifest)
        return {"name": name, "manifestSha256": hashlib.sha256(manifest).hexdigest(), "indexLine": 42}

    def write_snapshot(self, data=None):
        if data is None:
            data = json.dumps(self.data).encode()
        self.snapshot.write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def invoke(self, pin=None, root=None):
        if pin is None:
            pin = self.write_snapshot()
        return subprocess.run(
            [sys.executable, str(INVENTORY_SCRIPT), str(root or self.root),
             "--snapshot", str(self.snapshot), "--snapshot-sha256", pin],
            capture_output=True, timeout=5, check=False,
        )

    def assert_failure(self, result, reason):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertIn(reason, result.stderr)
        self.assertNotIn(b"private-", result.stderr)
        self.assertNotIn(PAYLOAD, result.stderr)

    def draft(self, data, *selections, pin=None, options=()):
        index = self.root.parent / "private-index.md"
        index.write_bytes(data)
        command = [sys.executable, str(DRAFT_SCRIPT), "--index", str(index),
                   "--index-sha256", pin or hashlib.sha256(data).hexdigest(), *options]
        for selection in selections:
            command.extend(("--archive", *selection))
        return subprocess.run(command, capture_output=True, timeout=5, check=False)

    def test_draft_and_verify_pinned_snapshot(self):
        first, last = self.data["archives"]
        first_pin, last_pin = first["manifestSha256"], last["manifestSha256"]
        data = (
            f"\ufeff# Evidence\r\n| `/example/{first['name']}` | `{first_pin.upper()}` | {first_pin} |\r"
            f"## `{last['name']}` ##\nManifest\t{last_pin}\t{'a' * 64}"
        ).encode()
        selections = ((last["name"], "4", last_pin.upper()), (first["name"], "2"))
        options = ("--source-index", "review export")
        result = self.draft(data, *selections, options=options)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        index_pin = hashlib.sha256(data).hexdigest()
        self.assertEqual(json.loads(result.stdout), {
            **self.data, "sourceIndex": "review export",
            "sourceIndexChecksum": index_pin, "sourceIndexSha256": index_pin,
            "archives": [{**last, "indexLine": 4}, {**first, "indexLine": 2}],
        })
        self.assertEqual(self.draft(data, *selections, pin=index_pin.upper(), options=options).stdout,
                         result.stdout)
        self.assertEqual(json.loads(self.draft(data, *selections).stdout)["sourceIndex"],
                         "evidence/index.md")
        snapshot_pin = self.write_snapshot(result.stdout)
        verified = self.invoke(snapshot_pin)
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(json.loads(verified.stdout), {
            "snapshot_sha256": snapshot_pin, "archive_count": 2,
            "file_count": 2, "bytes_verified": 2 * len(PAYLOAD),
        })

    def test_draft_rejects_unbound_or_invalid_selections(self):
        name = "private-first"
        digest, other = "a" * 64, "b" * 64
        valid = f"{name}\t{digest}".encode()
        for data, selections, options, reason in (
            (b"\xff", [(name, "1")], {"pin": other}, b"index SHA-256 does not match"),
            (b"\xff", [(name, "1")], {}, b"index must be UTF-8"),
            (b"x" * (1024 * 1024 + 1), [(name, "1")], {}, b"index exceeds the 1 MiB limit"),
            (f"{name}\t{digest}\t{other}".encode(), [(name, "1")], {}, b"ambiguous digest"),
            (valid, [(name, "1", other)], {}, b"explicit manifest SHA-256 must match"),
            (f"{name}\t{digest}f".encode(), [(name, "1")], {}, b"no whole SHA-256"),
            (valid, [(name, "2")], {}, b"1-based line"),
            (valid, [(name, "1"), (name, "1")], {}, b"row 2: duplicate archive name"),
            (valid, [("../" + name, "1")], {}, b"invalid archive name"),
            (valid, [("private-other", "1")], {}, b"archive name must appear"),
            (f"/storage/{name}-extra\t{digest}".encode(), [(name, "1")], {}, b"archive name must appear"),
            (f"## {name}\n## Other\n{digest}".encode(), [(name, "3")], {}, b"archive name must appear"),
            (f"- `/storage/{name}`\n\n## Other\n{digest}".encode(),
             [(name, "4")], {}, b"archive name must appear"),
            (f"- `/storage/{name}`\n## Other\n{digest}".encode(),
             [(name, "3")], {}, b"archive name must appear"),
            (f"## Review\n{digest}\n## Other\n/storage/{name}/INDEX.json".encode(),
             [(name, "2")], {}, b"archive name must appear"),
            (f"## Review\n/storage/{name}\n\n\n{digest}".encode(),
             [(name, "5")], {}, b"archive name must appear"),
            (f"/storage/{name}/other\t{digest}".encode(), [(name, "1")], {}, b"archive name must appear"),
            (f"/storage/{name}\n{digest}".encode(), [(name, "1")], {}, b"no whole SHA-256"),
        ):
            with self.subTest(reason=reason):
                self.assert_failure(self.draft(data, *selections, **options), reason)

    def test_draft_empty_headings_end_archive_context(self):
        name, digest = "private-first", "a" * 64
        for heading in ("##", "## \t", "  ## ### \t"):
            with self.subTest(heading=heading):
                data = f"## {name}\n{heading}\n{digest}\n".encode()
                self.assert_failure(self.draft(data, (name, "3")), b"archive name must appear")

    def test_draft_ignores_fenced_headings_and_locators(self):
        name, digest = "private-first", "a" * 64
        for opener, closer in (("````markdown", "`````"), ("~~~ markdown", "~~~")):
            with self.subTest(opener=opener):
                data = f"## Review\n{opener}\n## {name}\n{closer}\n{digest}\n".encode()
                self.assert_failure(self.draft(data, (name, "5")), b"archive name must appear")
                data = f"## Review\n{opener}\n/storage/{name}/INDEX.json\n{closer}\n{digest}\n".encode()
                self.assert_failure(self.draft(data, (name, "5")), b"archive name must appear")
                data = f"## {name}\n{opener}\n## Example\n{closer}\n{digest}\n".encode()
                result = self.draft(data, (name, "5"))
                self.assertEqual(result.returncode, 0, result.stderr)

        data = f"## Review\n````\n```\n/storage/{name}\n{digest}\n".encode()
        self.assert_failure(self.draft(data, (name, "5")), b"archive name must appear")

    def test_draft_ignores_fences_inside_list_items(self):
        digest = "a" * 64
        for prefix, indent, marker in (
            ("- ", "  ", "```"),
            ("  12. ", "      ", "```"),
            ("  + * ", "      ", "~~~"),
            ("  1) ", "     ", "~~~"),
        ):
            with self.subTest(prefix=prefix, marker=marker):
                data = (
                    f"{prefix}{marker}markdown\n{indent}## alpha\n{indent}{marker}\n"
                    f"{digest}\n\n## beta\n{digest}\n"
                ).encode()
                self.assert_failure(self.draft(data, ("alpha", "4")), b"archive name must appear")
                result = self.draft(data, ("beta", "7"))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["archives"], [
                    {"name": "beta", "manifestSha256": digest, "indexLine": 7},
                ])

    def test_draft_rejects_fragmented_bare_locators(self):
        digest = "a" * 64
        data = f"Locator: /storage/al`other`pha\t{digest}\n".encode()
        for name in ("alpha", "al"):
            with self.subTest(name=name):
                self.assert_failure(self.draft(data, (name, "1")), b"archive name must appear")

    def test_draft_accepts_archive_file_locators_and_nearby_bullets(self):
        name, digest = "private-first", "a" * 64
        for data, line in (
            (f"| `/storage/{name}/INDEX.json` | {digest} |", "1"),
            (f"## Review\n- Locator: /storage/{name}/SHA256SUMS\n\n- Manifest: {digest}\n", "4"),
            (f"## Review\n- Manifest: {digest}\n\n- Locator: `/storage/{name}`\n", "2"),
        ):
            with self.subTest(line=line):
                result = self.draft(data.encode(), (name, line))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["archives"], [
                    {"name": name, "manifestSha256": digest, "indexLine": int(line)},
                ])

    def test_exact_pins_odd_payload_names_and_unlisted_directories(self):
        (self.root / "private-unlisted").mkdir()
        (self.root / "private-unlisted-link").symlink_to("missing")
        self.data["archives"][0]["manifestSha256"] = self.data["archives"][0]["manifestSha256"].upper()
        pin = self.write_snapshot()
        result = self.invoke(pin.upper())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout), {
            "snapshot_sha256": pin, "archive_count": 2,
            "file_count": 2, "bytes_verified": 2 * len(PAYLOAD),
        })
        self.snapshot.write_bytes(self.snapshot.read_bytes() + b"\n")
        self.assert_failure(self.invoke(pin), b"snapshot SHA-256 does not match")
        self.assert_failure(self.invoke("private-pin"), b"64 hex digits")
        manifest = self.root / "private-last" / "SHA256SUMS"
        manifest.write_bytes(manifest.read_bytes().replace(b"  ", b" *", 1))
        self.assert_failure(self.invoke(), b"row 2: manifest SHA-256 does not match")

    def test_late_payload_tamper(self):
        path = os.fsencode(self.root / "private-last") + b"/odd\\name\n\xff"
        with open(path, "wb") as stream:
            stream.write(b"x" * len(PAYLOAD))
        self.assert_failure(self.invoke(), b"row 2: evidence file checksum mismatch")

    def test_unsafe_names_and_duplicates(self):
        row = self.data["archives"][1]
        for name in ("", ".", "..", "/private-name", "../private-name",
                     "./private-first", "private-first/", "a/../private-first",
                     "..\\private-name", "C:\\private-name", "private-name\0", "\ud800"):
            with self.subTest(name=name):
                row["name"] = name
                self.assert_failure(self.invoke(), b"row 2: invalid archive name")
        row["name"] = self.data["archives"][0]["name"]
        self.assert_failure(self.invoke(), b"row 2: duplicate archive name")

    def test_symlink_archive_root_ancestor_and_snapshot(self):
        (self.root / "private-link").symlink_to("private-last", target_is_directory=True)
        self.data["archives"][1]["name"] = "private-link"
        pin = self.write_snapshot()
        self.assert_failure(self.invoke(pin), b"row 2: could not read")
        alias = self.root.parent / "private-parent-link"
        alias.symlink_to(self.root.parent, target_is_directory=True)
        self.assert_failure(self.invoke(pin, alias / self.root.name), b"could not read the archive root")
        original = self.snapshot.with_suffix(".original")
        self.snapshot.rename(original)
        self.snapshot.symlink_to(original)
        self.assert_failure(self.invoke(pin), b"could not read a regular snapshot file")

    def test_repeated_directory_identity_is_rejected(self):
        with patch.object(sys, "path", [str(SCRIPT.parent), *sys.path]):
            module = runpy.run_path(str(INVENTORY_SCRIPT))
        archive = module["archive"]
        rows = module["snapshot_rows"](self.data)
        open_entry = os.open

        def open_alias(name, flags, *, dir_fd):
            # Model two names resolving to the same inode, as with a bind mount.
            if name == "private-last":
                name = "private-first"
            return open_entry(name, flags, dir_fd=dir_fd)

        with archive.archive_root(str(self.root)) as root:
            with patch.object(os, "open", side_effect=open_alias):
                with self.assertRaisesRegex(archive.VerificationError, "row 2: archive directory aliases"):
                    module["verify_archives"](root, rows)

    def test_snapshot_structure_and_limits(self):
        valid = json.dumps(self.data).encode()
        for data in (b'{"private-key": 0, ' + valid[1:-1] + b', "private-key": 1}',
                     valid.replace(b'"indexLine": 42', b'"indexLine": 42, "indexLine": 42', 1)):
            self.assert_failure(self.invoke(self.write_snapshot(data)), b"duplicate JSON key")
        self.assert_failure(self.invoke(self.write_snapshot(b"private-invalid-json")), b"invalid snapshot JSON")
        self.assert_failure(self.invoke(self.write_snapshot(b" " * (1024 * 1024 + 1))), b"1 MiB")
        for data, reason in (
            ({**self.data, "schemaVersion": True}, b"invalid snapshot schema"),
            ({**self.data, "schemaVersion": 2}, b"invalid snapshot schema"),
            ({**self.data, "format": "private-format"}, b"invalid snapshot schema"),
            ({**self.data, "sourceIndexChecksum": None}, b"invalid snapshot provenance"),
            ({**self.data, "archives": []}, b"nonempty archives array"),
        ):
            self.assert_failure(self.invoke(self.write_snapshot(json.dumps(data).encode())), reason)
        self.data["archives"][1]["indexLine"] = 0
        self.assert_failure(self.invoke(), b"row 2: invalid archive record")
        self.data["archives"][1].update(indexLine=42, manifestSha256="private-pin")
        self.assert_failure(self.invoke(), b"row 2: invalid archive record")


if __name__ == "__main__":
    unittest.main()
