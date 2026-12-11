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
        require(not result.get("isError"), f"MCP {name}: tool error")
        return result["structuredContent"], measurement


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


def mcp_queries(client, references, compact):
    results = {}
    detail, results["exact"] = client.tool("get_application", {"appId": APP})
    require(match_ids(detail, 1, "MCP exact") == [APP], "MCP exact: unexpected AppId")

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

    for label in ("name", "resource_scope"):
        page(label, SEARCHES[label][1], references[label], 0)
    for projection in (("full", "compact") if compact else ("full",)):
        for offset in (0, PAGE_SIZE):
            page(f"browse_{projection}_{offset}", {}, references["browse"], offset, projection)
    return results


def mcp_session(command, args, references, env, cwd):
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

            mcp_queries(client, references, compact)  # One untimed warmup of every supported case.
            measurements = mcp_queries(client, references, compact)
            rss = peak_rss_kib(process.pid)
            process.stdin.close()
            require(process.wait(timeout=args.timeout) == 0, "MCP server exited unsuccessfully")
            return {"server_info": initialize["serverInfo"], "compact_supported": compact,
                    "initialize": startup, "warm": measurements, "peak_rss_kib": rss}
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=args.timeout)


def benchmark(args, scratch):
    artifact_hash = sha256(args.binary.read_bytes())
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
    options = ["--snapshot", str(snapshot), "--revision", REVISION]
    binary = str(args.binary)
    cli = [binary, "catalog", "get", *options, "--id", APP]
    mcp = [binary, "catalog", "mcp", *options]
    references = {}
    for label, (flags, _, count, digest) in SEARCHES.items():
        result, _ = cli_call([binary, "catalog", "search", *options, *flags], args.timeout, env, scratch)
        ids = match_ids(result, count, f"CLI {label}")
        require(sha256("\n".join(ids).encode()) == digest, f"CLI {label}: pinned AppId digest mismatch")
        references[label] = ids

    runs = []
    for _ in range(args.runs):
        result, startup = cli_call(cli, args.timeout, env, scratch)
        require(match_ids(result, 1, "CLI exact") == [APP], "CLI exact: unexpected AppId")
        runs.append({"cli_get_process_start": startup, "mcp": mcp_session(mcp, args, references, env, scratch)})

    series = {
        "cli_get_process_start": [run["cli_get_process_start"] for run in runs],
        "mcp_initialize_process_start": [run["mcp"]["initialize"] for run in runs],
    }
    for label in runs[0]["mcp"]["warm"]:
        series[f"mcp_warm_{label}"] = [run["mcp"]["warm"][label] for run in runs]

    return {
        "schema_version": 1,
        "started_at_utc": args.started_at,
        "host": {"platform": platform.platform(), "python": platform.python_version()},
        "invocation": sys.argv,
        "benchmark_sha256": sha256(Path(__file__).read_bytes()),
        "artifact": {"path": binary, "source_revision": args.artifact_revision,
                     "build_label": args.artifact_build, "sha256": artifact_hash},
        "fixture": {"revision": REVISION, "files": fixture, "exact_app_id": APP,
                    "searches": {label: {"filters": filters, "count": count, "ordered_ids_sha256": digest}
                                 for label, (_, filters, count, digest) in SEARCHES.items()},
                    "page_size": PAGE_SIZE, "browse_offsets": [0, PAGE_SIZE]},
        "settings": {"runs": args.runs, "timeout_seconds": args.timeout, "mcp_warmups_per_case": 1,
                     "cli_peak_rss_kib": None, "protocol": PROTOCOL},
        "commands": {"cli_get": cli, "mcp": mcp},
        "summary": {label: {"median_ms": statistics.median(s["elapsed_ns"] for s in samples) / 1e6,
                            "response_bytes": sorted({s["response_bytes"] for s in samples})}
                    for label, samples in series.items()},
        "runs": runs,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path, help="trusted self-contained Linux executable")
    parser.add_argument("--artifact-revision", required=True, help="full source Git commit from build records")
    parser.add_argument("--artifact-build", required=True, help="build provenance label from build records")
    parser.add_argument("--runs", type=int, default=5, choices=range(1, 21), metavar="1..20")
    parser.add_argument("--timeout", type=int, default=15, choices=range(1, 61), metavar="1..60")
    parser.add_argument("--allow-missing-compact", action="store_true", help="allow a historical MCP server")
    args = parser.parse_args()
    args.started_at = datetime.now(timezone.utc).isoformat()
    args.binary = args.binary.resolve()
    if sys.platform != "linux":
        parser.error("this benchmark requires Linux")
    if len(args.artifact_revision) != 40 or set(args.artifact_revision) - set("0123456789abcdef"):
        parser.error("--artifact-revision must be a lowercase 40-character Git commit")
    if not args.binary.is_file() or not os.access(args.binary, os.X_OK):
        parser.error("--binary must be an executable file")

    try:
        with tempfile.TemporaryDirectory(prefix="tokenforge-catalog-benchmark-") as directory:
            report = benchmark(args, Path(directory))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, StopIteration) as error:
        parser.exit(1, f"Offline catalog benchmark failed: {error}\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
