#!/usr/bin/env python3
"""Measure the native Linux catalog CLI and stdio MCP against pinned public data."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
REVISION = "d897aaee88f294969514a137b374a8b9f281eae4"
FILES = ("applications.json", "applications.non-verified.json", "applications.verified-evidence.json")
PROTOCOL = "2025-11-25"
PAGE_SIZE = 25
MAX_FRAME = 32 * 1024 * 1024
APP = "0000000c-0000-0000-c000-000000000000"
RESOURCE = "00000003-0000-0000-c000-000000000000"
# Digests cover newline-separated AppIds in ascending order, with no final newline.
SEARCHES = {
    "name": (["--name", "Microsoft Graph"], {"name": "Microsoft Graph"},
             7, "0b76c585c91774188f298706b6c4efef6288066fa2a4cb24e15ebb9d388f4b5c"),
    "resource_scope": (["--resource", RESOURCE, "--scope", "User.Read"],
                       {"resourceId": RESOURCE, "scopes": ["User.Read"]},
                       171, "55bcc4268dddf9b0e4370ad3684aa6b756a945c031cb8bf7f27db813c9163501"),
    "browse": ([], {}, 2067, "6eacb21c8556c2d182ca4fb55f2346053cb7f12eb82df0da0dde2632a7096442"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_response(result):
    return json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False)


def check_parity(parity, label, result):
    if parity is None:
        return
    digest = sha256(canonical_response(result).encode("utf-8"))
    require(parity.setdefault(label, digest) == digest, f"{label}: catalog response differs between samples")


def match_ids(result, count, label):
    require(result["SchemaVersion"] == 1 and result["CatalogRevision"] == REVISION,
            f"{label}: unexpected result schema or catalog revision")
    require(result["Count"] == count, f"{label}: expected {count} matches")
    ids = [row["AppId"] for row in result["Applications"]]
    require(ids == sorted(set(ids)), f"{label}: expected unique AppIds in ascending order")
    return ids


class McpClient:
    def __init__(self, process, timeout):
        self.process = process
        self.timeout = timeout
        self.request_id = 0
        self.pending = bytearray()
        os.set_blocking(process.stdin.fileno(), False)

    def send(self, method, params=None, *, start=None, notification=False):
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        if not notification:
            self.request_id += 1
            message["id"] = self.request_id
        payload = (json.dumps(message) + "\n").encode("utf-8")
        start = time.perf_counter_ns() if start is None else start
        deadline = start + self.timeout * 10**9

        # Each fixed benchmark request fits in one atomic Linux pipe write.
        pipe = self.process.stdin.fileno()
        require(len(payload) <= os.fpathconf(pipe, "PC_PIPE_BUF"), "MCP request exceeds PIPE_BUF")
        remaining = deadline - time.perf_counter_ns()
        if remaining <= 0 or not select.select([], [pipe], [], remaining / 1e9)[1]:
            raise TimeoutError(f"MCP {method}: write timed out")
        self.process.stdin.write(payload)
        if notification:
            return None

        pipe = self.process.stdout.fileno()
        buffer = self.pending
        chunk = b""
        end = buffer.find(b"\n")
        while end < 0:
            remaining = deadline - time.perf_counter_ns()
            if remaining <= 0 or not select.select([pipe], [], [], remaining / 1e9)[0]:
                raise TimeoutError(f"MCP {method}: response timed out")
            chunk = os.read(pipe, 65536)
            require(chunk, f"MCP {method}: server closed stdout")
            end = chunk.find(b"\n")
            if end < 0:
                require(len(buffer) + len(chunk) < MAX_FRAME, f"MCP {method}: response exceeds byte limit")
                buffer.extend(chunk)

        finished = time.perf_counter_ns()
        if finished > deadline:
            raise TimeoutError(f"MCP {method}: response timed out")
        size = len(buffer) + end + 1 if chunk else end + 1
        require(size <= MAX_FRAME, f"MCP {method}: response exceeds byte limit")
        measurement = {"elapsed_ns": finished - start, "response_bytes": size}
        if chunk:
            if buffer:
                buffer.extend(chunk)
            else:
                buffer = chunk
        if size == len(buffer):
            raw = buffer
            self.pending = bytearray()
        else:
            raw = buffer[:size]
            self.pending = bytearray(memoryview(buffer)[size:])
        response = json.loads(raw)
        require(response.get("jsonrpc") == "2.0" and response.get("id") == self.request_id,
                f"MCP {method}: unexpected response envelope")
        require("error" not in response, f"MCP {method}: JSON-RPC error")
        return response["result"], measurement

    def tool(self, name, arguments):
        result, measurement = self.send("tools/call", {"name": name, "arguments": arguments})
        require(isinstance(result, dict) and not result.get("isError"), f"MCP {name}: tool error")
        structured = result.get("structuredContent")
        content = result.get("content")
        require(isinstance(structured, dict), f"MCP {name}: missing structured catalog result")
        require(isinstance(content, list) and len(content) == 1 and isinstance(content[0], dict)
                and content[0].get("type") == "text" and isinstance(content[0].get("text"), str),
                f"MCP {name}: expected one text catalog result")
        try:
            text_result = json.loads(content[0]["text"])
        except ValueError as error:
            raise ValueError(f"MCP {name}: invalid JSON in text catalog result") from error
        require(canonical_response(text_result) == canonical_response(structured),
                f"MCP {name}: text and structured catalog results differ")
        return structured, measurement


def peak_rss_kib(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            fields = line.split()
            if len(fields) == 3 and fields[0] == "VmHWM:" and fields[2] == "kB":
                return int(fields[1])
    except OSError:
        pass
    return None


def cli_call(command, timeout, env, cwd):
    start = time.perf_counter_ns()
    result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            timeout=timeout, env=env, cwd=cwd, check=True)
    finished = time.perf_counter_ns()
    measurement = {"elapsed_ns": finished - start, "response_bytes": len(result.stdout)}
    return json.loads(result.stdout), measurement


def mcp_queries(client, references, compact, parity=None):
    results = {}
    detail, results["exact"] = client.tool("get_application", {"appId": APP})
    require(match_ids(detail, 1, "MCP exact") == [APP], "MCP exact: unexpected AppId")
    check_parity(parity, "mcp_warm_exact", detail)

    def page(label, filters, ids, offset, projection="full"):
        arguments = dict(filters, pageSize=PAGE_SIZE, offset=offset)
        if compact:
            arguments["projection"] = projection
        result, results[label] = client.tool("search_applications", arguments)
        expected_ids = ids[offset:offset + PAGE_SIZE]
        require(match_ids(result, len(ids), label) == expected_ids, f"{label}: unexpected page AppIds")
        next_offset = offset + len(expected_ids)
        require(result["PageSize"] == PAGE_SIZE and result["Offset"] == offset
                and result["NextOffset"] == (next_offset if next_offset < len(ids) else None),
                f"{label}: unexpected page metadata")
        for row in result["Applications"]:
            require(("MatchingEvidence" in row, "MatchedNames" in row)
                    == (projection == "full", projection == "compact"),
                    f"{label}: unexpected projection")
        check_parity(parity, f"mcp_warm_{label}", result)

    for label in ("name", "resource_scope"):
        page(label, SEARCHES[label][1], references[label], 0)
    for projection in (("full", "compact") if compact else ("full",)):
        for offset in (0, PAGE_SIZE):
            page(f"browse_{projection}_{offset}", {}, references["browse"], offset, projection)
    return results


def mcp_session(command, args, references, env, cwd, parity):
    start = time.perf_counter_ns()
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          bufsize=0, env=env, cwd=cwd) as process:
        try:
            client = McpClient(process, args.timeout)
            initialize, startup = client.send("initialize", {
                "protocolVersion": PROTOCOL, "capabilities": {},
                "clientInfo": {"name": "tokenforge-offline-catalog-benchmark", "version": "1"},
            }, start=start)
            require(initialize["protocolVersion"] == PROTOCOL and "tools" in initialize["capabilities"],
                    "MCP initialize: unexpected protocol or capabilities")
            client.send("notifications/initialized", notification=True)
            listing, _ = client.send("tools/list")
            search = next(tool for tool in listing["tools"] if tool["name"] == "search_applications")
            projections = search["inputSchema"]["properties"].get("projection", {}).get("enum", [])
            compact = "compact" in projections
            require(compact or args.allow_missing_compact, "MCP search does not advertise compact projection")

            for _ in range(args.warmup_count):
                mcp_queries(client, references, compact)
            measurements = [mcp_queries(client, references, compact, parity)
                            for _ in range(args.warm_samples)]
            rss = peak_rss_kib(process.pid)
            process.stdin.close()
            require(process.wait(timeout=args.timeout) == 0, "MCP server exited unsuccessfully")
            report = {"server_info": initialize["serverInfo"], "compact_supported": compact,
                      "initialize": startup, "warm": measurements[0], "peak_rss_kib": rss}
            if len(measurements) > 1:
                report["additional_warm_samples"] = measurements[1:]
            return report
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=args.timeout)


def prepare_artifact(binary, revision, build_label, options, args, env, cwd, parity):
    artifact = {"path": str(binary), "source_revision": revision,
                "build_label": build_label, "sha256": file_sha256(binary)}
    launch = [str(binary)]
    if binary.suffix == ".dll":
        launch = [str(args.dotnet), "exec", str(binary)]
        artifact["app_local_files"] = {
            path.name: file_sha256(path)
            for path in sorted(binary.parent.iterdir())
            if path.is_file() and (path.suffix in (".dll", ".json") or ".so" in path.suffixes)
        }
    cli = [*launch, "catalog", "get", *options, "--id", APP]
    mcp = [*launch, "catalog", "mcp", *options]
    references = {}
    for label, (flags, _, count, digest) in SEARCHES.items():
        result, _ = cli_call([*launch, "catalog", "search", *options, *flags], args.timeout, env, cwd)
        ids = match_ids(result, count, f"CLI {label}")
        require(sha256("\n".join(ids).encode()) == digest, f"CLI {label}: pinned AppId digest mismatch")
        check_parity(parity, f"cli_search_{label}", result)
        references[label] = ids
    return {
        "artifact": artifact,
        "commands": {"cli_get": cli, "mcp": mcp},
        "runs": [],
    }, references


def measured_series(runs):
    series = {
        "cli_get_process_start": [[run["cli_get_process_start"]] for run in runs],
        "mcp_initialize_process_start": [[run["mcp"]["initialize"]] for run in runs],
    }
    warm = [[run["mcp"]["warm"], *run["mcp"].get("additional_warm_samples", [])] for run in runs]
    for label in warm[0][0]:
        series[f"mcp_warm_{label}"] = [[sample[label] for sample in session] for session in warm]
    return series


def session_median_ns(samples):
    return statistics.median(sample["elapsed_ns"] for sample in samples)


def benchmark(args, scratch):
    snapshot = scratch / "snapshot"
    snapshot.mkdir()
    fixture = {}
    git_env = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
    for name in FILES:
        data = subprocess.run(["git", "--no-replace-objects", "cat-file", "blob", f"{REVISION}:{name}"],
                              cwd=ROOT, env=git_env, timeout=args.timeout, check=True,
                              stdout=subprocess.PIPE).stdout
        (snapshot / name).write_bytes(data)
        fixture[name] = {"sha256": sha256(data), "bytes": len(data)}

    env = {"PATH": os.defpath, "HOME": str(scratch), "LC_ALL": "C.UTF-8",
           "DOTNET_BUNDLE_EXTRACT_BASE_DIR": str(scratch / "bundle"), "DOTNET_EnableDiagnostics": "0"}
    runtime = None
    if args.dotnet is not None:
        installed = subprocess.run([str(args.dotnet), "--list-runtimes"], timeout=args.timeout, env=env, cwd=scratch,
                                   check=True, capture_output=True, text=True)
        runtime = {"path": str(args.dotnet), "sha256": file_sha256(args.dotnet),
                   "installed_runtimes": installed.stdout.splitlines()}
    options = ["--snapshot", str(snapshot), "--revision", REVISION]
    parity = {} if args.baseline_binary is not None else None
    candidate = prepare_artifact(args.binary, args.artifact_revision, args.artifact_build,
                                 options, args, env, scratch, parity)
    profiles = [candidate]
    if args.baseline_binary is not None:
        profiles.insert(0, prepare_artifact(args.baseline_binary, args.baseline_artifact_revision,
                                           args.baseline_artifact_build, options, args, env, scratch, parity))
    for index in range(args.runs):
        for profile, references in (profiles if index % 2 == 0 else reversed(profiles)):
            cli = profile["commands"]["cli_get"]
            result, startup = cli_call(cli, args.timeout, env, scratch)
            require(match_ids(result, 1, "CLI exact") == [APP], "CLI exact: unexpected AppId")
            check_parity(parity, "cli_get_process_start", result)
            mcp = mcp_session(profile["commands"]["mcp"], args, references, env, scratch, parity)
            profile["runs"].append({"cli_get_process_start": startup, "mcp": mcp})

    for profile, _ in profiles:
        profile["summary"] = {
            label: {"median_ms": statistics.median(map(session_median_ns, sessions)) / 1e6,
                    "response_bytes": sorted({s["response_bytes"] for session in sessions for s in session})}
            for label, sessions in measured_series(profile["runs"]).items()
        }
    report = {
        "schema_version": 1,
        "started_at_utc": args.started_at,
        "host": {"platform": platform.platform(), "python": platform.python_version()},
        "invocation": sys.argv,
        "benchmark_sha256": sha256(Path(__file__).read_bytes()),
        "fixture": {"revision": REVISION, "files": fixture, "exact_app_id": APP,
                    "searches": {label: {"filters": filters, "count": count, "ordered_ids_sha256": digest}
                                 for label, (_, filters, count, digest) in SEARCHES.items()},
                    "page_size": PAGE_SIZE, "browse_offsets": [0, PAGE_SIZE]},
        "settings": {"runs": args.runs, "timeout_seconds": args.timeout, "mcp_warmups_per_case": args.warmup_count,
                     "cli_peak_rss_kib": None, "protocol": PROTOCOL},
        **candidate[0],
    }
    if args.warm_samples != 1:
        report["settings"]["mcp_samples_per_case"] = args.warm_samples
    if runtime is not None:
        report["dotnet_host"] = runtime
    if parity is not None:
        baseline, _ = profiles[0]
        before = measured_series(baseline["runs"])
        after = measured_series(candidate[0]["runs"])
        report["comparison"] = {
            "baseline": baseline,
            "pair_order": ["baseline-first" if i % 2 == 0 else "candidate-first" for i in range(args.runs)],
            "median_paired_delta_ms": {
                label: statistics.median(session_median_ns(y) - session_median_ns(x)
                                         for x, y in zip(before[label], after[label], strict=True)) / 1e6
                for label in sorted(before.keys() & after.keys())
            },
            "baseline_only_cases": sorted(before.keys() - after.keys()),
            "candidate_only_cases": sorted(after.keys() - before.keys()),
            "common_catalog_response_sha256": {
                label: digest for label, digest in parity.items() if label not in (before.keys() ^ after.keys())
            },
        }
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path, help="trusted Linux executable or managed DLL")
    parser.add_argument("--artifact-revision", required=True, help="full source Git commit from build records")
    parser.add_argument("--artifact-build", required=True, help="build provenance label from build records")
    parser.add_argument("--baseline-binary", type=Path, help="compare with a second trusted Linux executable")
    parser.add_argument("--baseline-artifact-revision", help="full source Git commit of the baseline build")
    parser.add_argument("--baseline-artifact-build", help="build provenance label of the baseline")
    parser.add_argument("--dotnet", type=Path, help="trusted dotnet host required for managed DLLs")
    parser.add_argument("--runs", type=int, default=5, choices=range(1, 21), metavar="1..20")
    parser.add_argument("--timeout", type=int, default=15, choices=range(1, 61), metavar="1..60")
    parser.add_argument("--warmup-count", type=int, default=2, choices=range(1, 101), metavar="1..100",
                        help="unmeasured passes over the MCP cases per session")
    parser.add_argument("--warm-samples", type=int, default=1, choices=range(1, 201), metavar="1..200",
                        help="measured passes over the MCP cases per session")
    parser.add_argument("--allow-missing-compact", action="store_true", help="allow a historical MCP server")
    args = parser.parse_args()
    args.started_at = datetime.now(timezone.utc).isoformat()
    if sys.platform != "linux":
        parser.error("this benchmark requires Linux")
    if args.dotnet is not None:
        args.dotnet = args.dotnet.resolve()
        if not args.dotnet.is_file() or not os.access(args.dotnet, os.X_OK):
            parser.error("--dotnet must be an executable file")
    baseline = (args.baseline_binary, args.baseline_artifact_revision, args.baseline_artifact_build)
    if any(value is not None for value in baseline) and not all(baseline):
        parser.error("paired runs require --baseline-binary, --baseline-artifact-revision and --baseline-artifact-build")
    for prefix in ("", "baseline-") if args.baseline_binary else ("",):
        revision = getattr(args, f"{prefix}artifact-revision".replace("-", "_"))
        if len(revision) != 40 or set(revision) - set("0123456789abcdef"):
            parser.error(f"--{prefix}artifact-revision must be a lowercase 40-character Git commit")
        attr = f"{prefix}binary".replace("-", "_")
        binary = getattr(args, attr).resolve()
        if binary.suffix == ".dll":
            if args.dotnet is None:
                parser.error(f"--{prefix}binary requires --dotnet for a managed DLL")
            if not binary.is_file():
                parser.error(f"--{prefix}binary must name an existing managed DLL")
        elif not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"--{prefix}binary must be an executable file")
        setattr(args, attr, binary)

    try:
        with tempfile.TemporaryDirectory(prefix="tokenforge-catalog-benchmark-") as directory:
            report = benchmark(args, Path(directory))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, StopIteration) as error:
        parser.exit(1, f"Offline catalog benchmark failed: {error}\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
