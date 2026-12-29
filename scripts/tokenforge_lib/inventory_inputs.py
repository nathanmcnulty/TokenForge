"""Decode bounded inventory evidence and validate its identifier primitives."""

import hashlib
import json
from pathlib import Path
import re
import uuid


HASH = re.compile(r'^[a-f0-9]{64}$')


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key.')
        result[key] = value
    return result


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path, maximum=134217728):
    path = Path(path)
    if any(p.is_symlink() for p in (path, *path.parents)) or not path.is_file():
        raise ValueError('Expected unlinked regular evidence file.')
    if not 0 < path.stat().st_size <= maximum:
        raise ValueError('Evidence file size outside limit.')
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def guid(value):
    if not isinstance(value, str):
        raise ValueError('Identity must be a string.')
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        raise ValueError('Malformed GUID identity.') from None
    if not parsed.int or str(parsed) != value:
        raise ValueError('Identity must be a nonzero canonical GUID.')
    return value


def text(value, limit=1024):
    if not isinstance(value, str) or not value or len(value) > limit or any(ord(c) < 32 for c in value):
        raise ValueError('Invalid bounded evidence text.')
    return value


def namespace_id(value, namespace='AppId'):
    return namespace + ':' + (guid(value) if namespace not in ('ResourceIdentifier', 'ObservedAudience', 'SignInResourceId', 'SignInServicePrincipalId') else text(value))
