#!/usr/bin/env python3
"""Compare Linux TokenForge releases on deterministic, synthetic catalog workloads."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import runpy
import statistics
import subprocess
import sys
import tempfile
import time

# Reuse the bounded stdio client, including its text/structured result parity check.
MCP = runpy.run_path(str(Path(__file__).with_name("Measure-TokenForgeOfflineCatalog.py")))
require = MCP["require"]
sha256 = MCP["file_sha256"]
REVISION = "0123456789abcdef0123456789abcdef01234567"
RESOURCE = "aaaaaaaa-0000-0000-0000-000000000001"
NAMES = ["Synthetic Alpha", "Synthetic Beta", "Synthetic Gamma"]
SCOPES = ["Sample.Read", "Sample.Write"]
PAGE_SIZE = 25
FILTERS = {
    "broad_name": {"name": "synthetic"},
    "broad_resource_scope": {"resourceId": RESOURCE, "scopes": SCOPES},
    "broad_tenancy": {"tenancyEvidence": "unknown"},
}
CASES = ("private_audit_load", *FILTERS, "warm_pagination")
METRICS = ("peak_rss_kib", "latency_ms", "operations_per_second")


def write_json(path, data):
    with path.open("w", encoding="utf-8") as output:
        json.dump(data, output, separators=(",", ":"))


def generate_fixture(root, ids):
    applications, rejected, evidence = MCP["FILES"]
    claims = [{"Name": name, "Grants": [{"ResourceId": RESOURCE, "Scopes": SCOPES}]} for name in NAMES]
    records = {"Synthetic": {"Attributes": {"SourceClaims": claims}}}
    write_json(root / applications, {
        "Format": "TokenForgeApplicationMetadata", "SchemaVersion": 2,
        "Applications": {key: {"AppId": key, "Records": records} for key in reversed(ids)},
    })
    write_json(root / rejected, {
        "Format": "TokenForgeNonVerifiedApplications", "SchemaVersion": 1, "Applications": {},
    })
    write_json(root / evidence, {
        "Format": "TokenForgeVerifiedApplicationEvidence", "SchemaVersion": 1,
        "Applications": {key: {"EvidenceSource": "synthetic", "ObservedAtUtc": "2026-01-01"}
                         for key in ids},
    })
    files = {name: sha256(root / name) for name in MCP["FILES"]}
    source = {"path": "synthetic.json", "sha256": "7" * 64}

    def pair(key):
        return {
            "AppId": key, "ResourceId": RESOURCE,
            "publishedPermissionClaims": [{"scopes": SCOPES, "source": {}}],
            "tenantConsentEvidence": {"status": "unknown", "observations": []},
            "tokenScopeObservations": [
                {"ClientId": key, "ResourceId": RESOURCE, "Scopes": SCOPES,
                 "ObservedAt": f"2026-01-0{day}T00:00:00Z", "SourcePath": source["path"],
                 "SignatureValidated": False, "Evidence": "AnonymousTenantTokenObservation"}
                for day in range(1, 5)
            ],
        }

    write_json(root / "audit.json", {
        "format": "TokenForgeObservedClientAudit", "schemaVersion": 1,
        "catalog": {"commit": REVISION, "verifiedIds": [*ids, RESOURCE],
                    "sources": [{"path": name, "sha256": digest} for name, digest in files.items()]},
        "disclaimer": "Observed scopes are session/tenant dependent, not universal consent or guaranteed API access.",
        "coverage": {"clients": len(ids), "pairs": len(ids), "observations": 4 * len(ids)},
        "scopeSources": [source],
        "clients": [{"AppId": key, "after": {}, "catalogVerification": {}} for key in ids],
        "pairs": [pair(key) for key in ids],
    })
    write_json(root / "manifest.json", {
        "SchemaVersion": 3, "CatalogRevision": REVISION, "Files": files,
        "PrivateAuditSha256": sha256(root / "audit.json"),
    })
    return {file.name: {"bytes": file.stat().st_size, "sha256": sha256(file)} for file in sorted(root.iterdir())}


def search(client, ids, filters, offset, projection):
    result, measurement = client.tool("search_applications", {
        **filters, "projection": projection, "offset": offset, "pageSize": PAGE_SIZE,
    })
    end = offset + PAGE_SIZE
    require(result["SchemaVersion"] == 1 and result["CatalogRevision"] == REVISION
            and result["Count"] == len(ids) and result["Offset"] == offset and result["PageSize"] == PAGE_SIZE
            and result["NextOffset"] == (end if end < len(ids) else None)
            and [row["AppId"] for row in result["Applications"]] == ids[offset:end],
            "Unexpected synthetic search page")
    for row in result["Applications"]:
        if projection == "compact":
            require(row["MatchedNames"] == NAMES and "MatchingEvidence" not in row, "Invalid compact projection")
        else:
            claims = row["MatchingEvidence"][0]["Claims"]
            require([claim["Claim"]["Name"] for claim in claims] == NAMES, "Invalid full projection")
    return result, measurement["elapsed_ns"]


def measure(binary, case, root, env, ids, args):
    command = [binary, "catalog", "mcp", "--snapshot", root, "--revision", REVISION]
    if case == "private_audit_load":
        command.extend(["--trusted-manifest", root / "manifest.json", "--private-scope-audit", root / "audit.json"])

    start = time.perf_counter_ns()
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0,
                          env=env, cwd=root) as process:
        try:
            client = MCP["McpClient"](process, args.timeout)
            init, startup = client.send("initialize", {
                "protocolVersion": MCP["PROTOCOL"], "capabilities": {},
                "clientInfo": {"name": "synthetic-catalog-regression", "version": "1"},
            }, start=start)
            require(init["protocolVersion"] == MCP["PROTOCOL"], "Unexpected MCP protocol")
            client.send("notifications/initialized", notification=True)
            results, timings = [], []
            if case == "private_audit_load":
                peak = MCP["peak_rss_kib"](process.pid)
                timings.append(startup["elapsed_ns"])
                # Exercise the final pair after measuring load, outside the timing window.
                result, _ = client.tool("get_scope_evidence", {"appId": ids[-1], "resourceId": RESOURCE})
                observations = result["Audit"]["TokenScopeObservations"]
                require(len(observations) == 4 and all(
                    row["ClientId"] == ids[-1] and row["ResourceId"] == RESOURCE and row["Scopes"] == SCOPES
                    for row in observations), "Unexpected audit observations")
                results.append(result)
            else:
                warm = case == "warm_pagination"
                filters = FILTERS["broad_resource_scope" if warm else case]
                if warm:
                    search(client, ids, filters, 0, "compact")
                    search(client, ids, filters, 0, "full")
                for index in range(args.pages if warm else 1):
                    offset = (index + 1) * PAGE_SIZE if warm else 0
                    result, elapsed = search(client, ids, filters, offset, "full" if index % 2 else "compact")
                    timings.append(elapsed)
                    results.append(result)
                peak = MCP["peak_rss_kib"](process.pid)
            require(peak and peak > 0, "Linux VmHWM unavailable")
            process.stdin.close()
            require(process.wait(timeout=args.timeout) == 0, "MCP failed on shutdown")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    digest = hashlib.sha256(MCP["canonical_response"](results).encode()).hexdigest()
    return digest, {"peak_rss_kib": peak, "elapsed_ns": timings,
                    "latency_ms": statistics.median(timings) / 1e6,
                    "operations_per_second": len(timings) * 1e9 / sum(timings)}


def profile(binary, label):
    return {"label": label, "sha256": sha256(binary),
            "cases": {case: {"samples": []} for case in CASES}}


def compare(candidate, baseline, limit):
    changes, regressions = {}, []
    for case in CASES:
        current, previous = candidate["cases"][case], baseline["cases"][case]
        require(current["result_sha256"] == previous["result_sha256"], f"{case} result mismatch")
        changes[case] = {}
        for metric in METRICS:
            old = previous["median"][metric]
            require(math.isfinite(old) and old > 0, f"Invalid baseline {metric}")
            delta = 100 * (current["median"][metric] - old) / old
            changes[case][metric] = delta
            degradation = -delta if metric == "operations_per_second" else delta
            if limit is not None and degradation > limit:
                regressions.append(f"{case}.{metric}")
    return {"change_percent": changes, "max_regression_percent": limit, "regressions": regressions}


def benchmark(args, root):
    ids = [f"00000001-0000-0000-0000-{index:012d}" for index in range(1, args.apps + 1)]
    workload = {"applications": args.apps, "page_size": PAGE_SIZE, "warm_pages": args.pages,
                "files": generate_fixture(root, ids), "protocol": MCP["PROTOCOL"]}
    candidate = profile(args.binary, args.label)
    report = {"schema_version": 1, "created_utc": datetime.now(timezone.utc).isoformat(),
              "host": {"kernel": platform.release(), "machine": platform.machine(), "python": platform.python_version()},
              "workload": workload, "candidate": candidate}
    profiles = [(args.binary, candidate)]
    if args.baseline_report:
        saved = json.loads(args.baseline_report.read_bytes())
        require(saved["schema_version"] == 1 and saved["workload"] == workload, "Baseline workload differs")
        report["baseline"] = saved["candidate"]
        report["baseline_host"] = saved["host"]
    elif args.baseline_binary:
        report["baseline"] = profile(args.baseline_binary, args.baseline_label)
        profiles.insert(0, (args.baseline_binary, report["baseline"]))

    env = {"PATH": os.defpath, "HOME": str(root), "TMPDIR": str(root), "LC_ALL": "C.UTF-8",
           "DOTNET_BUNDLE_EXTRACT_BASE_DIR": str(root / "bundle"), "DOTNET_EnableDiagnostics": "0"}
    # Extract single-file runtime dependencies before any timed process starts.
    for binary, _ in profiles:
        check = subprocess.run([binary, "catalog", "check", "--snapshot", root, "--revision", REVISION],
                               env=env, cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               timeout=args.timeout, check=True)
        require(json.loads(check.stdout)["VerifiedApplicationCount"] == args.apps, "Snapshot count mismatch")
    for case in CASES:
        for run in range(args.runs):
            for binary, artifact in (profiles if run % 2 == 0 else reversed(profiles)):
                digest, sample = measure(binary, case, root, env, ids, args)
                data = artifact["cases"][case]
                require(data.setdefault("result_sha256", digest) == digest, f"{case} results changed between runs")
                data["samples"].append(sample)
        for _, artifact in profiles:
            data = artifact["cases"][case]
            data["median"] = {key: statistics.median(row[key] for row in data["samples"]) for key in METRICS}
    if "baseline" in report:
        report["comparison"] = compare(candidate, report["baseline"], args.max_regression_percent)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--label", default="candidate")
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument("--baseline-binary", type=Path)
    baseline.add_argument("--baseline-report", type=Path)
    parser.add_argument("--baseline-label", default="baseline")
    parser.add_argument("--max-regression-percent", type=float)
    parser.add_argument("--apps", type=int, default=20000)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--pages", type=int, default=10)
    parser.add_argument("--timeout", type=int, default=90, help="seconds per MCP exchange")
    args = parser.parse_args()
    if sys.platform != "linux" or platform.machine() != "x86_64":
        parser.error("requires Linux x64")
    if min(args.pages, args.runs, args.timeout) < 1 or not args.pages * PAGE_SIZE < args.apps <= 32000:
        parser.error("use positive runs/pages/timeout and pages * 25 < apps <= 32000")
    limit = args.max_regression_percent
    if limit is not None and (not math.isfinite(limit) or limit < 0 or not (args.baseline_binary or args.baseline_report)):
        parser.error("a finite nonnegative regression limit requires a baseline")
    args.binary = args.binary.resolve(strict=True)
    if args.baseline_binary:
        args.baseline_binary = args.baseline_binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="tokenforge-regression-") as scratch:
        report = benchmark(args, Path(scratch))
    print(json.dumps(report, indent=2, allow_nan=False))
    return 1 if report.get("comparison", {}).get("regressions") else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as error:
        sys.exit(f"Catalog benchmark failed: {error}")
