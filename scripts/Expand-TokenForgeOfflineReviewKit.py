"""Verify and expand a pinned TokenForge offline review kit on Linux."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
from tempfile import TemporaryDirectory, TemporaryFile
from zipfile import BadZipFile, ZIP_STORED, ZipFile


MANIFEST = 'MANIFEST.json'
CHUNK = 64 * 1024
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_FILE = 32 * 1024 * 1024
MAX_MANIFEST = 1024 * 1024
MAX_CENTRAL = 1024 * 1024
MAX_MEMBERS = 1024
SHA256 = re.compile(r'[0-9a-f]{64}')
COMMIT = re.compile(r'[0-9a-f]{40}')
COMPONENT = re.compile(r'[A-Za-z0-9._-]{1,255}')


class InvalidKit(ValueError):
    """A kit failed a recipient format or integrity check."""


def stage_archive(source, staged, expected_digest):
    digest = hashlib.sha256()
    size = 0
    # NONBLOCK lets us reject a FIFO immediately instead of blocking on open.
    fd = os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as incoming:
        info = os.fstat(incoming.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_ARCHIVE:
            raise InvalidKit('Archive must be a regular file within the size limit')
        while chunk := incoming.read(CHUNK):
            size += len(chunk)
            if size > MAX_ARCHIVE:
                raise InvalidKit('Archive exceeds the size limit')
            staged.write(chunk)
            digest.update(chunk)
    if digest.hexdigest() != expected_digest:
        raise InvalidKit('Archive SHA-256 mismatch')
    return size


def zip_directory(staged, size):
    # The v1 producer writes a single-disk, comment-free, non-ZIP64 archive.
    footer = struct.Struct('<4s4H2IH')
    if size < footer.size:
        raise InvalidKit('Invalid ZIP footer')
    staged.seek(size - footer.size)
    magic, disk, start_disk, disk_count, count, length, offset, comment = footer.unpack(
        staged.read(footer.size)
    )
    if (magic != b'PK\x05\x06' or disk or start_disk or comment or disk_count != count
            or not 1 <= count <= MAX_MEMBERS or not 46 * count <= length <= MAX_CENTRAL
            or offset + length + footer.size != size):
        raise InvalidKit('Invalid ZIP directory or ZIP limits exceeded')
    return offset, length, count


def member_parts(name):
    parts = name.split('/')
    if (len(name) > 1024 or len(parts) > 32
            or any(not COMPONENT.fullmatch(part) or part.endswith('.') for part in parts)):
        raise InvalidKit('Unsafe member path')
    return parts


def check_local_header(staged, entry, offset, directory_offset):
    header = struct.Struct('<4s5H3I2H')
    if entry.header_offset != offset or offset + header.size > directory_offset:
        raise InvalidKit('Invalid ZIP member layout')
    staged.seek(offset)
    magic, _, flags, method, _, _, crc, stored, size, name_length, extra = header.unpack(
        staged.read(header.size)
    )
    name = entry.filename.encode('ascii')
    end = offset + header.size + name_length + stored
    if (magic != b'PK\x03\x04' or flags != entry.flag_bits or method != ZIP_STORED
            or crc != entry.CRC or stored != entry.compress_size or size != entry.file_size
            or name_length != len(name) or extra or end > directory_offset
            or staged.read(name_length) != name):
        raise InvalidKit('Invalid ZIP local member header')
    return end


def check_members(archive, staged, directory):
    offset, length, count = directory
    entries = archive.infolist()
    if len(entries) != count:
        raise InvalidKit('ZIP member count mismatch')
    members = {}
    spellings = {}
    directories = set()
    central_size = 0
    for entry in entries:
        name = entry.filename
        if entry.orig_filename != name:
            raise InvalidKit('Unsafe member path')
        parts = member_parts(name)
        for depth in range(1, len(parts) + 1):
            prefix = '/'.join(parts[:depth])
            if spellings.setdefault(prefix.lower(), prefix) != prefix:
                raise InvalidKit('Aliased member path')
            if depth < len(parts):
                directories.add(prefix)
        limit = MAX_MANIFEST if name == MANIFEST else MAX_FILE
        if (name in members or entry.create_system != 3
                or not stat.S_ISREG(entry.external_attr >> 16)
                or entry.external_attr & 0x18 or entry.flag_bits & ~0x800
                or entry.extra or entry.comment or entry.volume
                or entry.compress_type != ZIP_STORED
                or not 0 <= entry.file_size == entry.compress_size <= limit):
            raise InvalidKit('Invalid or duplicate ZIP member')
        members[name] = entry
        central_size += 46 + len(name)
    if MANIFEST not in members or directories.intersection(members) or central_size != length:
        raise InvalidKit('Invalid ZIP member inventory')
    end = 0
    for entry in sorted(entries, key=lambda item: item.header_offset):
        end = check_local_header(staged, entry, end, offset)
    if end != offset:
        raise InvalidKit('Invalid ZIP member layout')
    return members


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidKit('Duplicate JSON key in manifest')
        result[key] = value
    return result


def invalid_constant(_value):
    raise InvalidKit('Invalid JSON constant in manifest')


def check_manifest(raw, members, source_commit):
    try:
        manifest = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object,
                              parse_constant=invalid_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise InvalidKit('Invalid manifest JSON') from error
    if (type(manifest) is not dict
            or manifest.keys() != {'format', 'schemaVersion', 'sourceCommit', 'files'}
            or manifest['format'] != 'TokenForgeOfflineReviewKit'
            or type(manifest['schemaVersion']) is not int or manifest['schemaVersion'] != 1
            or type(manifest['files']) is not dict):
        raise InvalidKit('Invalid v1 manifest schema')
    if manifest['sourceCommit'] != source_commit:
        raise InvalidKit('Source commit mismatch')
    files = manifest['files']
    if not files or files.keys() != members.keys() - {MANIFEST}:
        raise InvalidKit('Manifest member inventory mismatch')
    for name, record in files.items():
        if (type(record) is not dict or record.keys() != {'bytes', 'sha256'}
                or type(record['bytes']) is not int or record['bytes'] != members[name].file_size
                or type(record['sha256']) is not str or not SHA256.fullmatch(record['sha256'])):
            raise InvalidKit('Invalid manifest payload record or member size')
    return files


def extract_payload(archive, members, files, stage):
    total = 0
    for name, record in files.items():
        target = stage / name
        target.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        size = 0
        with archive.open(members[name]) as incoming, target.open('xb') as outgoing:
            while chunk := incoming.read(CHUNK):
                size += len(chunk)
                if size > record['bytes']:
                    raise InvalidKit('Payload size mismatch')
                digest.update(chunk)
                outgoing.write(chunk)
        if size != record['bytes'] or digest.hexdigest() != record['sha256']:
            raise InvalidKit('Payload size or SHA-256 mismatch')
        total += size
    return total


def promote_output(staging, output):
    # The trusted receiver runs from a single file under python -I, before any
    # kit code can be trusted. Keep this primitive local to that entry point.
    at_fdcwd = -100
    rename_noreplace = 1
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as error:
        raise InvalidKit('Atomic output promotion requires Linux renameat2') from error
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(at_fdcwd, os.fsencode(staging), at_fdcwd, os.fsencode(output), rename_noreplace):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def expand(source, archive_sha256, source_commit, output):
    if not SHA256.fullmatch(archive_sha256) or not COMMIT.fullmatch(source_commit):
        raise InvalidKit('Use full lowercase archive SHA-256 and source commit pins')
    if output.name in ('', '..'):
        raise InvalidKit('Choose a fresh output directory name')
    if os.path.lexists(output):
        raise InvalidKit('Output already exists')
    prefix = '.tokenforge-receive-'
    if output.name.startswith(prefix):
        # Use a disjoint prefix so the scratch directory cannot be the output.
        prefix = '.tokenforge-unpack-'
    with TemporaryDirectory(prefix=prefix, dir=output.parent) as scratch:
        stage = Path(scratch) / 'kit'
        with TemporaryFile(dir=scratch) as staged:
            size = stage_archive(source, staged, archive_sha256)
            directory = zip_directory(staged, size)
            with ZipFile(staged) as archive:
                members = check_members(archive, staged, directory)
                raw = archive.read(members[MANIFEST])
                files = check_manifest(raw, members, source_commit)
                stage.mkdir(mode=0o700)
                with (stage / MANIFEST).open('xb') as manifest:
                    manifest.write(raw)
                total = extract_payload(archive, members, files, stage)
        promote_output(stage, output)
    return dict(archiveSha256=archive_sha256, sourceCommit=source_commit,
                payloadFiles=len(files), payloadBytes=total)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--archive-sha256', required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--output-directory', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        receipt = expand(args.archive, args.archive_sha256, args.source_commit, args.output_directory)
    except InvalidKit as error:
        parser.exit(1, f'Offline review kit failed: {error}\n')
    except OSError as error:
        parser.exit(1, f'Offline review kit I/O failed: {error.strerror or "I/O error"}\n')
    except (BadZipFile, UnicodeError, ValueError, NotImplementedError, EOFError, struct.error):
        parser.exit(1, 'Offline review kit failed: invalid ZIP or manifest data\n')
    print(json.dumps(receipt, sort_keys=True))


if __name__ == '__main__':
    main()
