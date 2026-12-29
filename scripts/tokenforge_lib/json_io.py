"""Strict JSON, content pins, and shared CLI utilities."""

import argparse
import hashlib
from importlib import import_module
from importlib.util import find_spec
import json
from pathlib import Path
import re


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON key')
        result[key] = value
    return result


def reject_json_constant(value):
    raise ValueError(f'Invalid JSON constant: {value}')


def decode_json(raw, *, encoding='utf-8', parse_float=None):
    return json.loads(raw.decode(encoding), object_pairs_hook=unique_object,
                      parse_constant=reject_json_constant, parse_float=parse_float)


def read_json_file(path, *, encoding='utf-8', parse_float=None):
    return decode_json(Path(path).read_bytes(), encoding=encoding, parse_float=parse_float)


def sha256_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def sha256_file(path):
    hasher = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            hasher.update(chunk)
    return hasher.hexdigest()


def digest(value):
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(',', ':'))
    return sha256_bytes(raw.encode())


def hex_id(value, length):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{%d}' % length, value)


def is_commit(value):
    return bool(hex_id(value, 40))


def is_sha256(value):
    return bool(hex_id(value, 64))


class RedactedArgumentParser(argparse.ArgumentParser):
    error_status = 2
    error_message = 'error: invalid arguments, see --help\n'

    def error(self, message):
        self.exit(self.error_status, self.error_message)


def load_script(name):
    """Import a sibling by its stem, sharing the standard import cache."""
    stem = name.removesuffix('.py')
    if not re.fullmatch(r'[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)+', stem):
        raise ValueError('Expected a hyphenated script name')
    path = Path(__file__).resolve().parents[1] / (stem + '.py')
    spec = find_spec(stem)
    if spec is None or spec.origin is None or Path(spec.origin).resolve() != path:
        raise ImportError(f'Sibling script unavailable: {stem}')
    return import_module(stem)
