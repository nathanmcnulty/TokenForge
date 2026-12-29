"""Validate private lab configuration and commit worker files durably."""

from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import tempfile

from tokenforge_lib.catalog_review import canonical_json
from tokenforge_offline_catalog import app_id_is_canonical, decode

CONFIG_FIELDS = {'tenantId', 'clientId', 'principalName', 'modulePath', 'portalModulePath',
                 'dependencyLockPath', 'passkeyPath',
                 'redirectUri', 'issueNodeId', 'issuer'}
OPTIONAL_FIELDS = {'principalId', 'passkeyModulePath', 'registrationLimit', 'registrationClientId'}


def private_path(path, *, directory=False):
    mode = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if mode.st_uid != os.getuid() or mode.st_mode & 0o077 or not kind(mode.st_mode):
        raise ValueError('Expected an owned private directory or regular file')
    if not directory and mode.st_nlink != 1:
        raise ValueError('Linked private files are refused')
    return path


def load_config(path):
    with private_path(path).open('rb') as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError('Configuration exceeds 16 KiB')
    config = decode(raw)
    if not isinstance(config, dict) or config.keys() - OPTIONAL_FIELDS != CONFIG_FIELDS:
        raise ValueError('Unexpected configuration fields')
    if (not all(app_id_is_canonical(config[key]) for key in ('tenantId', 'clientId'))
            or ('principalId' in config and not app_id_is_canonical(config['principalId']))
            or not re.fullmatch(r'[^@\s]{1,160}@[^@\s]{1,159}', config['principalName'])
            or not re.fullmatch(r'[A-Za-z0-9_.@-]{1,100}', config['issuer'])
            or not re.fullmatch(r'[A-Za-z0-9_=-]{1,128}', config['issueNodeId'])
            or config['redirectUri'] != 'https://login.microsoftonline.com/common/oauth2/nativeclient'):
        raise ValueError('Invalid identity or callback configuration')
    registration_limit = config.get('registrationLimit', 0)
    if (type(registration_limit) is not int or not 0 <= registration_limit <= 10
            or (registration_limit and ('principalId' not in config
                or not app_id_is_canonical(config.get('registrationClientId'))
                or config['registrationClientId'] == config['clientId']))):
        raise ValueError('Registration requires a bounded limit, pinned principal and separate client')
    for key in ('modulePath', 'portalModulePath', 'dependencyLockPath', 'passkeyPath'):
        if not Path(config[key]).is_absolute():
            raise ValueError('Use absolute installation and passkey paths')
    return config


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_json(path, document, *, replace=False, exclusive=False):
    data = canonical_json(document)
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if exclusive:
            # The registration interlock must never replace an existing marker.
            os.link(temporary, path)
        else:
            # Run directories have a single writer under the worker lock.
            if not replace and os.path.lexists(path):
                raise FileExistsError(path)
            os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
    sync_directory(path.parent)
    return hashlib.sha256(data).hexdigest()


@contextmanager
def worker_lock(state):
    lock_fd = os.open(state / '.worker.lock', os.O_CREAT | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    with os.fdopen(lock_fd, 'r+b') as lock:
        if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
            raise ValueError('Invalid worker lock')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
