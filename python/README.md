# TokenForge catalog bindings

Install the wheel into a Python 3.10 or later environment using
`python -m pip install --no-index /path/to/tokenforge_catalog-0.1.0-py3-none-any.whl`.
The package has no Python runtime dependencies. Supply a trusted native
TokenForge executable to query a local snapshot.

## Offline quickstart

After installing the wheel, run the [Python example](../examples/offline-catalog/search_and_lookup.py)
from the repository root. Replace the executable path with your local path.

```sh
python examples/offline-catalog/search_and_lookup.py "/path/to/native/tokenforge"
```

The example uses the three bundled snapshot files and a fictional 40-character
revision in caller-labelled mode. It prints two JSON results. The search for
`Paper Lantern Archive` with the `Lantern.Read` scope and the exact lookup by
application ID both return the same fictional application with `Count` set to 1.

For your own snapshot, pass its directory and full 40-character revision to
`PublishedCatalog`. Pass an [independently trusted manifest](../docs/a1-catalog-search.md#verify-an-offline-snapshot)
as `trusted_manifest` to verify the requested revision and all three files on
every query.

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
