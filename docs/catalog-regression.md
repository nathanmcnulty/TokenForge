# Synthetic catalog regression checks

Use Python 3.10+ and trusted, self-contained Linux x64 TokenForge executables on a quiet host with readable process status under `/proc`. The suite generates all data in a temporary directory and runs only local `catalog check` and stdio `catalog mcp`. It accepts no snapshot or audit path. No Git history, credentials or live services are required.

## Compare two builds

Use the same SDK, publishing options and machine when possible. Supply paths to the actual executables so the peak RSS measurement covers the server process.

```sh
python3 -IB scripts/Measure-TokenForgeCatalogRegression.py \
  --binary ./new/tokenforge --label new \
  --baseline-binary ./old/tokenforge --baseline-label old > comparison.json
```

For comparisons across releases, save one report and reuse its candidate as the baseline.

```sh
python3 -IB scripts/Measure-TokenForgeCatalogRegression.py \
  --binary ./old/tokenforge --label old > baseline.json
python3 -IB scripts/Measure-TokenForgeCatalogRegression.py \
  --binary ./new/tokenforge --label new --baseline-report baseline.json > comparison.json
```

Defaults are `--apps 20000 --runs 3 --pages 10 --timeout 90`. Timeout applies per exchange in seconds. Select up to 32,000 applications and ensure there are more than 25 times the requested warm pages. Use `--apps 51 --pages 2 --runs 1` for a functional smoke check including a partial final page. Keep application and page counts identical when comparing reports.

## Workloads and timing

An untimed catalog check verifies the application count and allows bundle extraction. Each case runs in a fresh process for each sample. Paired builds alternate order between runs.

| Case | Timed operation |
| --- | --- |
| `private_audit_load` | Process launch through the MCP initialize response with a v3 manifest and synthetic private-format audit. Each application has one pair with four observations. The suite checks the final pair after sampling memory. |
| `broad_name` | First compact page for a case-insensitive name substring matching three claims per application. |
| `broad_resource_scope` | First compact page for a resource and two scopes on the same grant. |
| `broad_tenancy` | First compact page for unknown tenancy across the entire verified partition. |
| `warm_pagination` | Successive 25-row pages alternating compact and full, after priming both projections of the resource and scope query on page zero. |

Search timings exclude startup. They span writing each request through reading its complete response line, before client JSON decoding. The suite checks counts, page order, offsets, projection content and text/structured parity. It requires identical result digests across runs and builds. Saved comparisons also require the same schema, protocol, workload parameters and fixture hashes. Compare host metadata and build labels before interpreting differences.

## Read the report

The JSON includes binary SHA-256 hashes, fixture sizes and hashes, per-case raw samples and medians. Each sample reports individual `elapsed_ns` values, median latency in milliseconds and operations per second computed from total timed duration. One operation is one initialization or one page. `peak_rss_kib` is Linux VmHWM through the case, including startup and priming. It measures the server process as a whole and cannot isolate allocations from the cache.

`comparison.change_percent` gives signed changes relative to baseline medians. Higher latency or RSS and lower throughput indicate regressions. By default the comparison is descriptive. With a baseline, add `--max-regression-percent N` to emit the report and exit 1 if any degradation exceeds N percent. Establish a tolerance from repeated measurements on comparable hosts. Invalid inputs, protocol failures and parity mismatches fail without a comparison report.
