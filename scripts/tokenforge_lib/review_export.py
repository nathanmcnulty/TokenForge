"""Export pinned review rounds and read ordered chain manifests."""

import re
import stat
from pathlib import Path

from tokenforge_lib.catalog_pack import isolated_catalog_git_environment, write_catalog_pack
from tokenforge_offline_catalog import canonical, decode
from tokenforge_lib.review_chain import replay_chain
from tokenforge_lib.review_files import (
    MAX_BUNDLE, MAX_FILE, MAX_RECEIPT, ReviewInputError, SHA256, copy_evidence, digest,
    file_bytes, output_transaction, private_write, validate_header,
)


def read_chain_manifest(path, pin):
    try:
        directory = path.parent.resolve(strict=True)
        raw = file_bytes(directory / path.name, MAX_RECEIPT, pin)
    except ReviewInputError as exc:
        raise ReviewInputError(f'Chain manifest: {exc}') from exc
    except OSError as exc:
        raise ReviewInputError('Chain manifest must be a readable regular file') from exc
    try:
        manifest = decode(raw.decode('utf-8'))
    except (ValueError, RecursionError) as exc:
        raise ReviewInputError('Chain manifest must be strict UTF-8 JSON') from exc
    validate_header(manifest, 'TokenForgeCatalogReviewChainManifest', {'rounds'})
    if not isinstance(manifest['rounds'], list) or not manifest['rounds']:
        raise ReviewInputError('Chain manifest requires a nonempty ordered rounds array')

    rounds = []
    for index, entry in enumerate(manifest['rounds'], start=1):
        if (not isinstance(entry, dict) or entry.keys() != {'path', 'sha256'}
                or not isinstance(entry['path'], str)
                or not isinstance(entry['sha256'], str) or not SHA256.fullmatch(entry['sha256'])):
            raise ReviewInputError(f'Chain manifest round {index} requires a path and an exact SHA-256 pin')
        locator = entry['path']
        parts = locator.split('/')
        if (any(part in ('', '.', '..') for part in parts)
                or re.search(r'[\\:\x00-\x1f\ud800-\udfff]', locator)):
            raise ReviewInputError(f'Chain manifest round {index} requires a relative directory path')
        root = directory
        for part in parts:
            root /= part
            try:
                mode = root.lstat().st_mode
            except OSError as exc:
                raise ReviewInputError(f'Chain manifest round {index} directory could not be read') from exc
            if not stat.S_ISDIR(mode):
                raise ReviewInputError(f'Chain manifest round {index} path must use real directories without symlinks')
        rounds.append((root, entry['sha256']))
    return rounds


def export_directory(path):
    absolute = path.absolute()
    for directory in (*reversed(absolute.parents), absolute):
        if not stat.S_ISDIR(directory.lstat().st_mode):
            raise ReviewInputError('Chain export paths must use real directories without symlinks')
    return absolute.resolve(strict=True)


def export_chain(catalog_repo, rounds, output, *, include_catalog=False):
    rounds = [(export_directory(Path(root)), pin) for root, pin in rounds]
    output = export_directory(output.parent) / output.name
    if any(output.is_relative_to(root) for root, _ in rounds):
        raise ReviewInputError('Chain export cannot be inside a source round')
    entries = [{'path': f'round-{index:04d}', 'sha256': pin}
               for index, (_, pin) in enumerate(rounds, start=1)]
    manifest = canonical({'format': 'TokenForgeCatalogReviewChainManifest', 'schemaVersion': 1,
                          'rounds': entries})
    if len(manifest) > MAX_RECEIPT:
        raise ReviewInputError('Chain export manifest exceeds its size limit')

    def pack(stage):
        git_env = isolated_catalog_git_environment() if include_catalog else None
        replay = replay_chain(catalog_repo, rounds, git_env=git_env)
        for (root, pin), entry in zip(rounds, entries):
            export_directory(root)
            target = stage / entry['path']
            target.mkdir(mode=0o700)
            copy_evidence(root / 'BUNDLE.json', target / 'BUNDLE.json', MAX_RECEIPT, pin)
            # The replay admitted this exact receipt and every inventory name.
            receipt = decode(file_bytes(target / 'BUNDLE.json', MAX_RECEIPT, pin))
            remaining = MAX_BUNDLE
            for name, expected in sorted(receipt['files'].items()):
                source, destination = root / name, target / name
                if source.parent != root:
                    export_directory(source.parent)
                    destination.parent.mkdir(mode=0o700, exist_ok=True)
                remaining -= copy_evidence(source, destination, min(MAX_FILE, remaining), expected)
        private_write(stage / 'chain.json', manifest)
        commits = sorted({row['catalogCommit'] for row in replay['rounds']})
        summary = {'format': 'TokenForgeCatalogReviewChainExport', 'schemaVersion': 1,
                   'manifest': 'chain.json', 'manifestSha256': digest(manifest), 'rounds': entries,
                   'catalogCommits': commits}
        if include_catalog:
            summary['catalogPack'] = 'catalog.pack'
            summary['catalogPackSha256'] = write_catalog_pack(catalog_repo, commits, stage / 'catalog.pack',
                                                             git_env=git_env)
        return summary

    return output_transaction(output, pack)
