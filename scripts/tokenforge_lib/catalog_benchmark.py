"""Shared catalog benchmark primitives for bounded Linux stdio and sample validation."""

import hashlib
import json
import os
from pathlib import Path
import select
import time

from tokenforge_offline_catalog import CATALOG_PATHS


PROTOCOL = "2025-11-25"
PAGE_SIZE = 25
MAX_FRAME = 32 * 1024 * 1024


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
