"""Load pinned review snapshots and grant captures for refresh reports."""

from tokenforge_lib import observed_audit
from tokenforge_offline_catalog import CATALOG_PATHS, OfflineCatalog, decode, read_blob
from tokenforge_lib.review_files import MAX_RECEIPT, ReviewInputError, file_bytes
from tokenforge_lib.review_plan import grant_capture_entries
from tokenforge_lib.review_rounds import verify_bundle


def pinned_round(repo, path, pin, catalog_pins=None, audit_verifier=None):
    receipt, audit, cases = verify_bundle(path, pin, audit_verifier=audit_verifier)
    files = receipt['files']
    catalog = OfflineCatalog(repo, receipt['catalogCommit'])
    pins = None if catalog_pins is None else catalog_pins.get(catalog.commit)
    if pins is None:
        pins = {name: read_blob(catalog, name)[1]['sha256'] for name in CATALOG_PATHS}
        if catalog_pins is not None:
            catalog_pins[catalog.commit] = pins
    if any(value != files[f'snapshot/{name}'] for name, value in pins.items()):
        raise ReviewInputError('The review snapshot differs from the pinned catalog')
    plan = decode(file_bytes(path / 'plan.json', MAX_RECEIPT, files['plan.json']))
    return catalog, receipt, audit, cases, plan


def grant_captures(path, plan, files):
    captures = []
    for grant_input in grant_capture_entries(plan):
        name = f'inputs/{grant_input["file"]}'
        if files.get(name) != grant_input['sha256']:
            raise ReviewInputError('The directory grant input differs from the plan')
        captures.append(observed_audit.read_consent(path / name, grant_input['sha256']))
    return captures


def require_adjacent(old, new, baseline_pin):
    if (new['previousBundleSha256'] != baseline_pin or new['files']['baseline.json'] != old['files']['audit.json']):
        raise ReviewInputError('The current round must directly follow the pinned baseline round')


def verified_clients(catalog, audit):
    clients = catalog.partition(True)['Applications']
    if clients.keys() != set(audit['catalog']['verifiedIds']):
        raise ReviewInputError('Verified AppIds differ from the audit denominator')
    return clients
