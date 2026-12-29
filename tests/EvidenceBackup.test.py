"""Synthetic multi-archive backup, readback and full restore drills."""

import hashlib
from importlib import import_module
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
SCRIPT = SCRIPTS / "Backup-TokenForgeEvidence.py"
VERIFY = SCRIPTS / "Verify-TokenForgeEvidenceInventory.py"
sys.path.insert(0, str(SCRIPTS))
from tokenforge_lib import evidence_archive, evidence_copy, evidence_inventory

backup = import_module(SCRIPT.stem)
PRIVATE = "private-archive-never-emit"
DATA = b"private synthetic payload"


def digest(data):
    return hashlib.sha256(data).hexdigest()


class EvidenceBackup(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix=PRIVATE)
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.source = self.base / "source"
        self.source.mkdir()
        self.target = self.base / "backup"
        self.snapshot = self.base / "inventory.json"
        self.names = [PRIVATE, "second exact name "]
        rows = []
        for name in self.names:
            directory = self.source / name
            (directory / "nested").mkdir(parents=True)
            (directory / "nested/record").write_bytes(DATA)
            manifest = digest(DATA).encode() + b"  ./nested/record\n"
            (directory / "SHA256SUMS").write_bytes(manifest)
            rows.append({"name": name, "manifestSha256": digest(manifest), "indexLine": len(rows) + 1})
        (self.source / "ignored").write_bytes(DATA)
        self.doc = {"format": "TokenForgeEvidenceIndexPinSnapshot", "schemaVersion": 1,
                    "sourceIndex": PRIVATE, "sourceIndexChecksum": "b" * 64, "sourceIndexSha256": "b" * 64,
                    "archives": rows}
        self.pin = self.save()
        self.second = self.source / self.names[1] / "nested/record"

    def save(self):
        data = json.dumps(self.doc, indent=2).encode() + b"\r\n"
        self.snapshot.write_bytes(data)
        return digest(data)

    def invoke(self, source=None, output=None, snapshot=None, pin=None, fail=False):
        result = subprocess.run([sys.executable, "-I", "-B", "-S", SCRIPT, source or self.source,
                                 output or self.target, "--snapshot", snapshot or self.snapshot,
                                 "--snapshot-sha256", pin or self.pin], capture_output=True, timeout=5)
        for token in (PRIVATE.encode(), DATA, b"Traceback", str(self.base).encode()):
            self.assertNotIn(token, result.stdout + result.stderr)
        self.assertFalse(list(self.base.glob(".tokenforge-backup-*")))
        if fail:
            self.assertEqual(result.returncode, 1, result)
            self.assertEqual(result.stdout, b"")
            self.assertTrue(result.stderr)
            return
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(result.stderr, b"")
        return json.loads(result.stdout)

    def test_read_only_generation_restore_and_independent_verification(self):
        receipt = self.invoke(pin=self.pin.upper())
        expected = {"snapshot_sha256": self.pin, "archive_count": 2, "file_count": 2,
                    "bytes_verified": len(DATA) * 2}
        self.assertEqual(receipt, dict(expected, same_volume=True, independent_storage_verified=False,
                                       destination_verified=True))
        self.second.write_bytes(b"changed after backup")
        restored = self.base / "restore"
        self.assertEqual(self.invoke(self.target / "archives", restored, self.target / "snapshot.json"), receipt)
        for generation in (self.target, restored):
            self.assertEqual((generation / "snapshot.json").read_bytes(), self.snapshot.read_bytes())
            self.assertEqual(set(os.listdir(generation / "archives")), set(self.names))
            for entry in [generation, *generation.rglob("*")]:
                self.assertEqual(entry.stat().st_mode & 0o777, 0o500 if entry.is_dir() else 0o400)
            for name in self.names:
                copy = generation / "archives" / name
                self.assertEqual((copy / "nested/record").read_bytes(), DATA)
                self.assertEqual((copy / "SHA256SUMS").read_bytes(), (self.source / name / "SHA256SUMS").read_bytes())
        independent = subprocess.run([sys.executable, "-B", "-S", VERIFY, restored / "archives",
                                      "--snapshot", self.snapshot, "--snapshot-sha256", self.pin],
                                     capture_output=True, check=True, timeout=5)
        self.assertEqual(json.loads(independent.stdout), expected)
        self.invoke(fail=True)
        self.assertEqual(self.second.read_bytes(), b"changed after backup")

    def test_requires_pinned_exact_records(self):
        for pin in ("0" * 64, PRIVATE):
            self.invoke(pin=pin, fail=True)
        row = self.doc["archives"][1]
        for name in ("../other", self.names[0], self.names[1].strip(), "/absolute"):
            row["name"] = name
            self.invoke(pin=self.save(), fail=True)
        self.assertFalse(self.target.exists())

    def test_no_partial_generation_when_later_archive_fails(self):
        self.second.write_bytes(b"corrupt")
        self.invoke(fail=True)
        self.assertFalse(self.target.exists())
        self.assertEqual(self.second.read_bytes(), b"corrupt")
        self.second.write_bytes(DATA)
        (self.second.parent / "unlisted").touch()
        self.invoke(fail=True)
        self.assertFalse(self.target.exists())

    def test_refuse_links_special_files_and_nested_outputs(self):
        link = self.base / "link"
        link.symlink_to(self.source)
        self.invoke(source=link, fail=True)
        self.invoke(output=link / "new", fail=True)
        self.invoke(output=self.source / "new", fail=True)
        self.assertFalse((self.source / "new").exists())
        link.unlink()
        for entry in (self.snapshot, self.second, self.source / PRIVATE / "SHA256SUMS"):
            entry.rename(link)
            entry.symlink_to(link)
            self.invoke(fail=True)
            entry.unlink()
            os.link(link, entry)
            self.invoke(fail=True)
            entry.unlink()
            link.rename(entry)
        self.second.unlink()
        os.mkfifo(self.second)
        self.invoke(fail=True)
        self.assertFalse(self.target.exists())
        self.second.unlink()
        self.second.write_bytes(DATA)
        self.target.symlink_to(self.base / "missing")
        self.invoke(fail=True)
        self.assertTrue(self.target.is_symlink())

    def test_destination_corruption_and_late_collision_fail_closed(self):
        real_restore = evidence_copy.restore

        def corrupt(source, pin, output):
            real_restore(source, pin, output)
            (Path(output) / "nested/record").write_bytes(b"bad copy")

        def run():
            backup.backup(str(self.source), str(self.target), str(self.snapshot), self.pin)

        with patch.object(evidence_copy, "restore", corrupt), self.assertRaises(evidence_archive.VerificationError):
            run()
        self.assertFalse(self.target.exists())
        verify = evidence_inventory.verify_archives

        def collide(root, rows):
            self.target.mkdir()
            return verify(root, rows)

        with patch.object(evidence_inventory, "verify_archives", collide), self.assertRaises(FileExistsError):
            run()
        self.assertEqual(list(self.target.iterdir()), [])
        self.assertFalse(list(self.base.glob(".tokenforge-backup-*")))


if __name__ == "__main__":
    unittest.main()
