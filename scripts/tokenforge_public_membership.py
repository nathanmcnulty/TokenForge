"""Project exact AppId membership from pinned TokenForge public capture bytes."""

import hashlib

from tokenforge_offline_catalog import app_id_is_canonical, decode


ZERO_ID = '00000000-0000-0000-0000-000000000000'


def capture_ids(name, path, sha256):
    # Only project identity membership from the exact published bytes.
    with path.open('rb') as stream:
        raw = stream.read(8388609)
    if len(raw) > 8388608 or hashlib.sha256(raw).hexdigest() != sha256:
        raise ValueError(f'{name} capture exceeds the size limit or fails the pinned SHA-256')
    data = decode(raw)
    if name == 'roadtools':
        values = list(data['apps']) + list(data['resourceidentifiers'].values())
        for app in data['apps'].values():
            values.extend(app['scopes'])
    elif name == 'resources':
        values = [row['resourceId'] for row in data]
    else:
        values = []
        for row in data:
            value = row['AppId']
            if row['Source'] == 'EntraDocs':
                value = value.strip()
                if not app_id_is_canonical(value.lower()) and value.lower() != ZERO_ID:
                    continue
            values.append(value)
    ids = {value.lower() for value in values} - {ZERO_ID}
    if not all(app_id_is_canonical(value) for value in ids):
        raise ValueError(f'{name} capture contains an invalid AppId')
    return ids
