# Find Example Notes offline

You have a name fragment, **Example**, and want the exact application ID
and the evidence for **Example Notes**. Use the three fictional applications
in the Linux x64 package. This exercise reads local files and needs no
account, profile, network connection or running service.

## Check the practice data

Start in the root of the [verified, extracted Linux x64 package](goal6-operator-runbook.md#verify-and-install-the-complete-package).
You should see `tokenforge`, `examples/catalog/` and `src/TokenForge/`.
If you are reading this in a checkout or the PowerShell module ZIP,
switch to the extracted native package first. Keep its root as
your working directory throughout. In Bash, run the blocks in order in the
same shell. Quoting the array keeps paths with spaces intact.

```bash
TF="$PWD/tokenforge"
catalog=(--snapshot "$PWD/examples/catalog"
         --revision 0123456789abcdef0123456789abcdef01234567
         --trusted-manifest "$PWD/examples/catalog-trusted.json")
"$TF" catalog check "${catalog[@]}"
```

Continue when `Succeeded` and `ManifestValidated` are true and
`VerifiedApplicationCount` is 3. Expect zero non-verified applications and
`ScopeEvidenceLoaded` false. The practice manifest checks the bundled bytes.
For real snapshots, get the full revision and [trusted manifest](a1-catalog-search.md#verify-an-offline-snapshot)
independently of the files you are checking.

## Find the right ID and inspect its evidence

Use a table to browse by name. Show one result at a time for this example.

```bash
browse=(--name Example --table --page-size 1)
"$TF" catalog search "${catalog[@]}" "${browse[@]}"
"$TF" catalog search "${catalog[@]}" "${browse[@]}" --page 2
```

Page 1 shows Example Calendar and suggests `--page 2`. Keep the same
snapshot, filters and page size. On page 2, copy the AppId for Example
Notes into the lookup below. The table previews names and shows whether
the manifest was verified. The lookup gives you the full evidence.

For automation, the same search returns JSON by default.

```bash
query=(--name Example --projection compact --page-size 1)
"$TF" catalog search "${catalog[@]}" "${query[@]}"
"$TF" catalog search "${catalog[@]}" "${query[@]}" --offset 1
```

The first page shows Example Calendar. `Count` is 2 across both pages.
The second command uses the first page's `NextOffset` of 1. Now
`MatchedNames` contains Example Notes and `NextOffset` is null. Copy that
row's `AppId` into the lookup.

```bash
"$TF" catalog get "${catalog[@]}" --id abcdef00-0000-0000-0000-000000000002 --evidence-summary
```

Expect one application. In `EvidenceSummary`, look for `LookupStatus`
equal to `matched` and `SnapshotTrust` equal to `manifestVerified`.
Expand `MatchingEvidence` and compare the two claims at the same AppId.

| Source | Published name |
| --- | --- |
| Practice directory | Example Notes |
| Practice index | Field Journal |

The search showed only the name containing “Example”. The exact lookup
shows both names and a `Name` entry in `MetadataConflicts`. Search for
“Journal” to approach the same record from the other label.

```bash
"$TF" catalog search "${catalog[@]}" --name Journal --projection compact --page-size 25
```

Expect `Count` 1 and `MatchedNames` containing only `Field Journal`.
Use the AppId to join the results. Cite both sources and the record
date in `ObservedAtUtc` (`2026-01-01T00:00:00Z`).
Manifest verification checks the snapshot bytes. It cannot tell you
which label is current or whether a rename occurred.

`UnknownFields` includes `SignInAudience`. The record alone cannot tell
you who can sign in, what a tenant consented to or which API calls would work.

## Repeat the lookup in your client

Each option starts from the same files and goes straight to the second
match. Choose any one. The [interface comparison](a1-catalog-search.md#catalog-capabilities-by-interface)
covers batch sizes and scope evidence.

### Use MCP over stdio

In the same Bash session, send these newline-delimited JSON-RPC messages.
The last line closes input and the server exits. No MCP client install is needed.

```bash
"$TF" catalog mcp "${catalog[@]}" --evidence-summary --structured-catalog-results <<'RPC'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"practice","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_applications","arguments":{"name":"Example","projection":"compact","pageSize":1,"offset":1}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_applications","arguments":{"name":"Journal","projection":"compact"}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_application","arguments":{"appId":"abcdef00-0000-0000-0000-000000000002"}}}
RPC
```

Response 2 lists the two tools used here. Inspect `result.structuredContent`
in responses 3 and 4 for the two searches and response 5 for both claims.
To keep
a client connected, follow the [stdio configuration guide](a2-catalog-mcp.md#configure-and-browse).

### Use Python

This optional step needs Python 3.10+ with `venv` and pip. Obtain the
matching `tokenforge-catalog` wheel separately from a trusted source.
The native archive includes neither Python nor the wheel. If you only
have the archive, continue with the CLI or MCP.

In Bash, set `TF_WHEEL` to the wheel's absolute path, for example
`TF_WHEEL="/media/offline/tokenforge_catalog-0.1.0-py3-none-any.whl"`.
Install it into a fresh temporary environment outside the package.

```bash
venv=$(mktemp -d)
python3 -m venv "$venv"
"$venv/bin/python" -m pip install --no-index --no-deps "$TF_WHEEL"
```

After installation succeeds, start `"$venv/bin/python"` from the package
root and run the following code.

```python
from pathlib import Path
from tokenforge_catalog import PublishedCatalog

catalog = PublishedCatalog(
    "examples/catalog", "0123456789abcdef0123456789abcdef01234567",
    executable=Path.cwd() / "tokenforge", trusted_manifest="examples/catalog-trusted.json",
)
page = catalog.search(name="Example", projection="compact", page_size=1, offset=1)
app = page["Applications"][0]
print(app["MatchedNames"][0], app["AppId"])
detail = catalog.get_application(app["AppId"], evidence_summary=True)
print(detail["EvidenceSummary"]["LookupStatus"])
```

### Use PowerShell

Start a fresh PowerShell 7.6+ session with `pwsh -NoProfile` in the package root.

```powershell
Import-Module ./src/TokenForge/TokenForge.psd1 -ErrorAction Stop
$catalog = @{
    NativeExecutablePath = "$PWD/tokenforge"
    SnapshotPath = "$PWD/examples/catalog"
    CatalogRevision = '0123456789abcdef0123456789abcdef01234567'
    TrustedManifestPath = "$PWD/examples/catalog-trusted.json"
}
$page = Find-TokenForgeApplicationEvidence @catalog -Name Example -Projection Compact -PageSize 1 -Offset 1
$app = $page.Applications[0]
"$($app.MatchedNames[0]) $($app.AppId)"
$detail = Find-TokenForgeApplicationEvidence @catalog -Lookup -AppId $app.AppId -EvidenceSummary
$detail.EvidenceSummary.LookupStatus
```

Both bindings should print `Example Notes abcdef00-0000-0000-0000-000000000002`
and then `matched`.

## Recover and retry

Try a miss in the original Bash session. The last digit changes from 2 to 9.

```bash
"$TF" catalog get "${catalog[@]}" --id abcdef00-0000-0000-0000-000000000009 --evidence-summary
```

Exit 0, `Count` 0 and `noMatchInSelectedPartition` mean the lookup worked.
Return to the second page and retry with the ID ending in 2. For an empty
search, remove filters one at a time and reset the offset to zero. On your
own data, use `--include-non-verified` if you intend to search both partitions.

| Symptom | How to recover |
| --- | --- |
| Missing file or `MissingCatalogInput` | Check the working directory and the two paths in `catalog`. Restore the complete `examples` directory from the verified package and rerun the check. |
| `InvalidCatalogInput` or revision error | Compare the 40 hexadecimal digits, manifest and file named in the diagnostic. Restore the matching files from the trusted source. Keep manifest validation enabled and rerun the check before querying. |
| MCP exits early or returns no tools | Keep stderr separate from JSON on stdout. Run the CLI check with the same paths, then restart the server and resend initialization before listing tools. A running server retains its startup snapshot. |
| Python import fails or a parameter is unknown | Check the active Python environment and wheel version. For PowerShell, restart and import the module from this package. Check `"$TF" catalog search --help` for paging support and use matching versions. |
| A binding reports a query failure | Run the equivalent native check and lookup to see the input diagnostic. For a timeout or oversized response, request fewer rows with compact projection, then inspect one ID at a time. |
