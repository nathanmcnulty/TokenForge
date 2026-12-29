# TokenForge catalog bindings

Install the wheel into a Python 3.10 or later environment using
`python -m pip install --no-index /path/to/tokenforge_catalog-0.1.0-py3-none-any.whl`.
The package has no Python runtime dependencies. Supply a trusted native
TokenForge executable to query a local snapshot.

## Build the wheel from source

Use the same Git revision as the native package. From the repository
root, use a Python 3.10+ environment with pip, setuptools 61+ and wheel
already installed. This Bash command builds the committed Python package
in a temporary directory without downloading dependencies.

```bash
wheelhouse=$(mktemp -d) &&
git archive HEAD python | tar -x -C "$wheelhouse" &&
python3 -m pip wheel --no-index --no-deps --no-build-isolation "$wheelhouse/python" -w "$wheelhouse" &&
export TF_WHEEL="$wheelhouse/tokenforge_catalog-0.1.0-py3-none-any.whl"
```

Pass `"$TF_WHEEL"` to pip or follow the
[packaged exercise](../docs/getting-started.md#use-python) in the same shell.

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

The [interface comparison](../docs/a1-catalog-search.md#catalog-capabilities-by-interface)
lists the supported operations and limits. Native `catalog get-many` accepts
up to 100 IDs. Python, PowerShell and MCP accept up to 25. PowerShell search
also limits `-Scope` to 64 filters of up to 256 characters each.

Search and single lookup return the CLI's v1 result as a dictionary. Empty results
have `Count` set to zero and `Applications` set to an empty list.
When you supply an application ID, both bindings check that the total
`Count` is at most one and each returned ID matches the requested GUID.
This includes compact results. A page past the match has `Count` set to
one, an empty `Applications` array and a null `NextOffset`.

## Catalog errors by interface

Supply non-blank paths for the snapshot, executable and any manifest or
scope evidence. Python and PowerShell reject blank paths before launching
the CLI. Use `.` explicitly for the current directory. Omit optional inputs
when unused.

| Interface | How to detect a failure |
| --- | --- |
| CLI | Catalog argument and input errors exit 1 with empty stdout and a v1 JSON diagnostic on stderr. `Code` is `OperationFailed`. For missing or invalid input files, `catalog check` adds `Reason` (`MissingCatalogInput` or `InvalidCatalogInput`). |
| MCP | Startup uses the same diagnostics as `catalog check`. Once connected, an invalid search argument returns JSON-RPC error `-32602`. The session remains open. |
| Python | Catch `subprocess.CalledProcessError` for nonzero exit, `subprocess.TimeoutExpired` for a timeout, or `tokenforge_catalog.CatalogResultError` for invalid output. The binding's exceptions expose `.code == "OperationFailed"`. Local option validation can raise `ValueError` or `TypeError` before launch. |
| PowerShell | A native query or result validation failure terminates without emitting a result. In a `catch` block, read `$_.Exception.Data['Code']` for `OperationFailed`. Parameter binding errors retain their PowerShell diagnostics. |

For a failed `check()`, `CatalogProcessError.reason` is `MissingCatalogInput`,
`InvalidCatalogInput` or `None`. PowerShell exposes the same optional reason in
`$_.Exception.Data['Reason']` for `-Check`. Use the general code if the reason is
absent. The binding never includes paths or native messages in the reason.

Executable discovery and launch failures can bypass `OperationFailed`.
Python may raise an `OSError` such as `FileNotFoundError` or `PermissionError`.
PowerShell can report a separate error if it cannot find the executable.

Python's `CatalogProcessError` and `CatalogTimeoutError` subclass the two
subprocess exceptions above. Their displayed messages omit the command and
captured output. Treat the exception fields, including `cmd`, `args`, `stdout`
and `stderr`, as sensitive. PowerShell discards native stderr.

The binding stops the CLI if stdout exceeds 128 MiB while reading. This
raises `CatalogResultError`. Try a smaller page, a smaller batch or the
compact search projection.
The 30-second deadline starts before launch and includes reading both
streams and waiting for exit. Python cannot interrupt OS process creation,
so a slow launch can delay `subprocess.TimeoutExpired` until launch returns.
On failure the binding closes its pipes, requests termination of the direct
child if still running, and waits up to 250 ms more for cleanup. It does
not terminate descendants or wait for them to close inherited pipes.
For process errors and timeouts, the binding retains up to the first 64 KiB
of stderr as bytes and drains any excess.

Calls remain synchronous and block the calling thread. The binding reads
pipes with selectors on POSIX. On Windows it checks available bytes with
`PeekNamedPipe` through the standard library. Neither path uses the
application's asyncio child watcher. An interrupt during collection runs
the same bounded cleanup before propagating `KeyboardInterrupt`. To keep
an asyncio loop responsive, use
`await asyncio.to_thread(catalog.search, page_size=25)`.

## Check a snapshot

Use `catalog.check()` in Python or `Find-TokenForgeApplicationEvidence -Check`
in PowerShell to run the native `catalog check` before querying. Both return
a schema v1 summary with `Succeeded`, `CatalogRevision`, `ManifestValidated`,
`VerifiedApplicationCount`, `NonVerifiedApplicationCount` and `ScopeEvidenceLoaded`.
Without a manifest, the revision is a caller-supplied label and
`ManifestValidated` is false.

```python
summary = catalog.check()
print(summary["VerifiedApplicationCount"], summary["NonVerifiedApplicationCount"])
```

```powershell
Find-TokenForgeApplicationEvidence -Check -SnapshotPath ./snapshot `
    -CatalogRevision $revision -NativeExecutablePath ./tokenforge `
    -TrustedManifestPath ./trusted/catalog.json
```

To check scope evidence, use a trusted version 2 manifest with
`catalog.check(public_scope_export="scopes.json")` or `-PublicScopeExportPath`.
For a private audit, use a trusted version 3 manifest with
`catalog.check(private_scope_audit="audit.json")` or `-PrivateScopeAuditPath`.
Supply only one scope input. Each later query validates its inputs again.

## Browse compact pages

With a native executable that supports `catalog search --page-size`, request a
bounded list of candidate IDs, matched names, and verification evidence.

```python
page = catalog.search(name="Example", projection="compact", page_size=25)
if page["NextOffset"] is not None:
    next_page = catalog.search(
        name="Example", projection="compact", page_size=25, offset=page["NextOffset"]
    )
```

`Count` is the total across pages. An offset alone uses a page size of 25.
The default search still returns all matches with full evidence.

## Look up several AppIds

With a native executable that supports `catalog get-many`, submit up to
25 exact AppIds in one query.

```python
batch = catalog.get_applications([first_app_id, second_app_id])
for row in batch["Results"]:
    print(row["AppId"], row["Result"]["Count"])
```

The binding returns one result per requested AppId, in order. Duplicate IDs
remain in the response. A miss contains the same empty result as
`get_application`. Use `include_non_verified=True` to include that partition.

## Look up scope evidence for several pairs

Use a native executable with `catalog get-scope-many` support and construct
`PublishedCatalog` with an independently trusted manifest. Supply a public
scope export for version 2 manifests or a private scope audit for version 3.

```python
batch = catalog.get_scope_evidence_batch(
    [(first_app_id, resource_id), (second_app_id, resource_id)],
    public_scope_export=scope_export_path,
    evidence_summary=True,
)
```

Supply 1–25 pairs. For one pair, use a one-element list, equivalent to a
native scoped `catalog get --id APP_GUID --resource RESOURCE_GUID`. With a
trusted v3 manifest, query a reviewed private audit as follows.

```python
row = catalog.get_scope_evidence_batch(
    [(first_app_id, resource_id)],
    private_scope_audit=audit_path,
    evidence_summary=True,
)["Results"][0]
```

Choose exactly one of `public_scope_export` and `private_scope_audit`.
Keep private audit results local to trusted consumers. Each entry has an
`AppId`, `ResourceId`, and `Result`. The batch preserves the input order,
duplicates, and empty evidence for misses.

## Local package validation

With setuptools and wheel already available in a Python build environment,
run the following from the checkout on Linux. This builds a wheel and source
distribution, rebuilds a wheel from the source archive, and tests each wheel
in a fresh virtual environment outside the checkout using synthetic data.

```sh
python tests/PublishedCatalogPython.test.py "/path/to/native/tokenforge"
```
