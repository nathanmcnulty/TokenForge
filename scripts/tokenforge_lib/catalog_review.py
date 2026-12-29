"""Build exact, canonical review receipts for public catalog candidates."""

import json

from tokenforge_lib.catalog_quality import CATALOG_FILES, PublicCatalogReview


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                       allow_nan=False) + '\n').encode()


def changes(before, after):
    return {key: {'before': before.get(key), 'after': after.get(key),
                  'added': key not in before, 'removed': key not in after}
            for key in sorted(before.keys() | after.keys())
            if key not in before or key not in after
            or canonical_json(before[key]) != canonical_json(after[key])}


def build_review(repo, parent, candidate, *, destination, ref):
    base = PublicCatalogReview(repo, parent)
    proposal = PublicCatalogReview(repo, candidate)
    raw_commit = proposal._read('cat-file', 'commit', candidate)
    headers = raw_commit.split(b'\n\n', 1)[0].splitlines()
    if [header for header in headers if header.startswith(b'parent ')] != [b'parent ' + parent.encode()]:
        raise ValueError('Candidate must be one commit directly on the expected parent')
    catalog_paths = {name.encode() for name in CATALOG_FILES}
    other_entries = []
    for snapshot in (base, proposal):
        tree = snapshot._read('ls-tree', '-z', snapshot.commit).split(b'\0')[:-1]
        other_entries.append([entry for entry in tree if entry.split(b'\t', 1)[1] not in catalog_paths])
    if other_entries[0] != other_entries[1]:
        raise ValueError('Candidate must change only the public catalog files')
    previous, _ = base.snapshot()
    proposed, hashes = proposal.snapshot()
    files = {}
    for name, before, after in zip(CATALOG_FILES, previous, proposed):
        before_apps = before.pop('Applications')
        after_apps = after.pop('Applications')
        metadata = changes(before, after)
        applications = changes(before_apps, after_apps)
        if metadata or applications:
            files[name] = {'metadata': metadata, 'applications': applications}
    if not any(file['applications'] or file['metadata'].keys() - {'CreatedAt', 'UpdatedAt'}
               for file in files.values()):
        raise ValueError('Candidate has no semantic catalog changes')
    return canonical_json({
        'schemaVersion': 1,
        'destination': destination,
        'ref': ref,
        'expectedParent': parent,
        'candidate': candidate,
        'commitObject': raw_commit.decode('utf-8'),
        'sha256': hashes,
        'changes': files,
    })
