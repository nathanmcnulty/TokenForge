"""Write local Git objects for a reviewed catalog candidate."""

import json
import subprocess

from tokenforge_offline_catalog import CATALOG_PATHS


def compact_json(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode()


def git_write(base, *args, data, environment=None):
    result = subprocess.run([*base.git, *args], input=data, capture_output=True,
                            env=base.environment | (environment or {}), timeout=30)
    if result.returncode:
        raise ValueError(f'Git {args[0]} failed: {result.stderr.decode(errors="replace").strip()}')
    return result.stdout.strip()


def candidate_commit(base, documents, changed, when, message):
    replacements = {}
    for index in sorted(changed):
        path = CATALOG_PATHS[index].encode()
        oid = git_write(base, 'hash-object', '-w', '--stdin', data=compact_json(documents[index]) + b'\n')
        replacements[path] = b'100644 blob ' + oid + b'\t' + path
    entries = base._read('ls-tree', '-z', base.commit).split(b'\0')[:-1]
    tree = git_write(base, 'mktree', '-z', data=b''.join(
        replacements.get(entry.split(b'\t', 1)[1], entry) + b'\0' for entry in entries))
    identity = {}
    for role in ('AUTHOR', 'COMMITTER'):
        identity[f'GIT_{role}_NAME'] = 'TokenForge Catalog Staging'
        identity[f'GIT_{role}_EMAIL'] = 'catalog-staging@tokenforge.invalid'
        identity[f'GIT_{role}_DATE'] = f'{int(when.timestamp())} +0000'
    return git_write(base, '-c', 'i18n.commitEncoding=UTF-8', 'commit-tree', '--no-gpg-sign',
                     tree.decode(), '-p', base.commit, data=(message + '\n').encode(),
                     environment=identity).decode()
