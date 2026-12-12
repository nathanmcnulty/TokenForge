# Offline catalog benchmark on Linux

From a TokenForge checkout with the public catalog commit
`d897aaee88f294969514a137b374a8b9f281eae4` already present locally, run with
Python 3 and a trusted Linux executable or local framework-dependent build. Record the source
commit and build label from the artifact's build records.

```sh
python3 -I scripts/Measure-TokenForgeOfflineCatalog.py \
  --binary /path/to/tokenforge --artifact-revision "$source_commit" \
  --artifact-build "$build_label" --runs 5 > catalog-benchmark.json
```

The script stages the three pinned public files from local Git objects and
uses a disposable directory and child environment. It compares CLI search
counts and ordered AppId digests to the pinned fixture expectations, then
checks MCP result IDs, counts, page order, continuation and projection
fields against those CLI references. It also checks that each tool result has
matching decoded text and structured content. Each serial run starts one CLI
exact lookup and one MCP server. By default, the server warms each supported case
twice so the lazy name and resource indexes can build before measurement. It
then measures exact lookup, name and resource/scope search, and full and
compact browse pages at offsets 0 and 25. Compact support is required by
default. Pass `--allow-missing-compact` for a historical server that does
not advertise it. Those runs record `compact_supported: false` and omit
compact samples. A failed check or timeout exits nonzero.

The JSON report records the benchmark, executable and fixture SHA-256
digests, artifact build label and source revision, invocation, settings,
host platform, raw samples and medians. CLI startup includes stdout drain
and process exit. MCP initialization covers spawn through the initialize
response. Warm timings cover request write through receipt of the complete
response line. Both timings stop before Python decodes JSON. Response bytes
count raw CLI stdout or the complete MCP
JSON-RPC line, including the newline and any duplicated text content.
Linux `VmHWM` gives the MCP process's peak resident memory through the
measured session when available. CLI peak RSS is unavailable in this
runner. Preflight reads warm the filesystem and bundle extraction caches.
The benchmark provides measurements for review and has no performance threshold.

## Compare two builds

Supply both executables and their build records to alternate which build runs
first in each pair. Both use the same fixture and timeout.

```sh
python3 -I scripts/Measure-TokenForgeOfflineCatalog.py \
  --binary /path/to/candidate/tokenforge --artifact-revision "$candidate_commit" \
  --artifact-build "$candidate_label" \
  --baseline-binary /path/to/baseline/tokenforge --baseline-artifact-revision "$baseline_commit" \
  --baseline-artifact-build "$baseline_label" --runs 6 > paired-catalog-benchmark.json
```

The top-level measurements describe the candidate. The `comparison` object
also records the baseline, execution order, and the median of each pair's
candidate minus baseline latency in milliseconds. Negative values indicate lower
latency. Cases supported by only one executable appear separately.

Paired mode checks full decoded catalog responses for CLI searches, exact CLI
lookup, and shared MCP cases. It exits nonzero if the evidence or another result
field differs. JSON property order and wire length can differ. Each build's
response byte counts remain available for comparing transport overhead.

## Measure steady-state MCP performance from local builds

Pass the `tokenforge.dll` from each framework-dependent Linux build and use
`--dotnet` to choose the same local .NET host for both. Keep the build's app
files together. The report records the host hash, its installed runtime list,
and hashes for the app's adjacent assemblies, runtime files, and libraries.

```sh
python3 -I scripts/Measure-TokenForgeOfflineCatalog.py \
  --dotnet /path/to/sdk/dotnet \
  --binary /path/to/candidate/tokenforge.dll --artifact-revision "$candidate_commit" \
  --artifact-build "$candidate_label" \
  --baseline-binary /path/to/baseline/tokenforge.dll --baseline-artifact-revision "$baseline_commit" \
  --baseline-artifact-build "$baseline_label" \
  --warmup-count 8 --warm-samples 25 --runs 6 > steady-state-catalog-benchmark.json
```

Each MCP process runs the full set of cases on every pass. The report uses the
median within each process before aggregating across processes or calculating
paired differences. Additional raw measurements follow the first pass in
`additional_warm_samples`. CLI startup and MCP initialization each retain one
measurement per process.

The retained baseline uses the December 1 Linux x64 qualification binary
from source `ce096c9bce041c70b9b4c12bccc013d899f72f60`, older than benchmark
base `073004221ef72fbc07b18e451329622a98fe38bf`. Its executable SHA-256 is
`de27fc47d713a643c6246d4e2bff6f7880191289c4c3e1aeb82ece76650fb68e`.
Use `--allow-missing-compact` with that artifact. Supply an exact-main or
optimized executable with compact support to collect both projections.
See the [retained build receipt](linux-installed-catalog-qualification.md#2026-12-01-recovery-at-ce096c9bce041c70b9b4c12bccc013d899f72f60).
