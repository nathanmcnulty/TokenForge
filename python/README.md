# TokenForge catalog bindings

Install the wheel into a Python 3.10 or later environment using
`python -m pip install --no-index /path/to/tokenforge_catalog-0.1.0-py3-none-any.whl`.
The package has no Python runtime dependencies. Supply a trusted native
TokenForge executable and a local snapshot containing all three catalog
files, along with its full 40-character revision.

```python
from tokenforge_catalog import PublishedCatalog

catalog = PublishedCatalog(
    "./Published snapshot",
    revision,
    executable="./Native package/tokenforge",
    trusted_manifest="/trusted/catalog.json",
)
matches = catalog.search(name="Example", scopes=["Read", "Write"])
application = catalog.get_application(app_id, include_non_verified=True)
```

Use an [independently trusted manifest](../docs/a1-catalog-search.md#verify-an-offline-snapshot)
to verify the requested revision and all three files on every query. Omit
`trusted_manifest` to use caller-labelled mode.

Both methods return the CLI's v1 result as a dictionary. Empty results
have `Count` set to zero and `Applications` set to an empty list.
A nonzero exit raises `subprocess.CalledProcessError`. Invalid result JSON,
an invalid result envelope, or an unsupported version raises
`tokenforge_catalog.CatalogResultError`.

## Local package validation

With setuptools and wheel already available in a Python build environment,
run the following from the checkout on Linux. This builds a wheel and source
distribution, rebuilds a wheel from the source archive, and tests each wheel
in a fresh virtual environment outside the checkout using synthetic data.

```sh
python tests/PublishedCatalogPython.test.py "/path/to/native/tokenforge"
```
