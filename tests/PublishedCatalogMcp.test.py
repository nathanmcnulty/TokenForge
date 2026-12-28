"""Walk a fresh stdio MCP connection and compare it with the native CLI."""
from concurrent.futures import Future
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from threading import Thread

FIXTURE = Path(__file__).with_name("fixtures") / "a2-catalog-mcp.json"
CATALOG = runpy.run_path(str(Path(__file__).with_name("PublishedCatalogSearch.test.py")))
cli = CATALOG["cli"]
run_bounded = CATALOG["run_bounded"]
FILES = CATALOG["FILES"]


class Client:
    def __init__(self, process, *, timeout=10):
        # Callers supply unbuffered binary pipes so reads return available bytes.
        self.process = process
        self.timeout = timeout
        self.request_id = 0
        self.pending = bytearray()

    def _exchange(self, payload, label, notification):
        remaining = memoryview(payload)
        while remaining:
            remaining = remaining[self.process.stdin.write(remaining):]
        if notification:
            return None
        while (end := self.pending.find(b"\n")) < 0:
            chunk = self.process.stdout.read(65536)
            assert chunk, f"Server closed stdout before completing {label}"
            self.pending.extend(chunk)
        response = json.loads(self.pending[:end])
        del self.pending[:end + 1]
        return response

    def send(self, method, params=None, *, notification=False):
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        if not notification:
            self.request_id += 1
            message["id"] = self.request_id
        label = f"MCP {method}"
        if method == "tools/call":
            label += f" ({params['name']})"
        payload = (json.dumps(message) + "\n").encode("utf-8")
        result = Future()

        def exchange():
            try:
                result.set_result(self._exchange(payload, label, notification))
            except BaseException as error:
                result.set_exception(error)

        # Anonymous pipes are blocking on Windows. Keep both halves of the
        # exchange on one worker and enforce a single deadline from this thread.
        worker = Thread(target=exchange, daemon=True)
        worker.start()
        worker.join(self.timeout)
        if worker.is_alive():
            self.process.kill()
            self.process.wait()
            raise TimeoutError(f"{label} timed out after {self.timeout:g}s")
        response = result.result()
        if notification:
            return
        assert response["jsonrpc"] == "2.0" and response["id"] == self.request_id, response
        return response

    def call(self, name, arguments):
        return self.send("tools/call", {"name": name, "arguments": arguments})

    def result(self, name, arguments):
        response = self.call(name, arguments)
        assert "result" in response, response
        result = response["result"]
        assert not result.get("isError"), result
        data = result["structuredContent"]
        assert result["content"][0]["type"] == "text"
        assert json.loads(result["content"][0]["text"]) == data
        return data


def initialize_client(client):
    initialize = client.send("initialize", {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "tokenforge-walkthrough", "version": "1"},
    })["result"]
    assert initialize["protocolVersion"] == "2025-11-25"
    assert "tools" in initialize["capabilities"]
    client.send("notifications/initialized", notification=True)
    listing = client.send("tools/list")["result"]
    assert "nextCursor" not in listing
    tools = listing["tools"]
    assert {tool["name"] for tool in tools} == {"search_applications", "get_application"}
    assert all(tool["inputSchema"]["type"] == "object" for tool in tools)
    assert all(tool["annotations"]["readOnlyHint"] and not tool["annotations"]["openWorldHint"] for tool in tools)
    print("tools/list: search_applications, get_application")


def check_queries(command, client, fixture, page_size=100):
    revision = fixture["revision"]
    for case in fixture["searches"]:
        arguments = case["arguments"]
        expected = cli(command, "search", arguments)
        check_expected(expected, case, revision)
        assert set(expected) == {"SchemaVersion", "CatalogRevision", "Count", "Applications"}
        rows = []
        offset = pages = 0
        while offset is not None:
            request = dict(arguments, pageSize=page_size, offset=offset)
            page = client.result("search_applications", request)
            assert set(page) == set(expected) | {"Offset", "PageSize", "NextOffset"}
            for key in ("SchemaVersion", "CatalogRevision", "Count"):
                assert page[key] == expected[key], (case["label"], key, page[key])
            assert page["Offset"] == offset and page["PageSize"] == page_size
            assert len(page["Applications"]) == min(page_size, expected["Count"] - offset)
            if offset == 0:
                assert page == client.result("search_applications", request)
            rows.extend(page["Applications"])
            next_offset = offset + len(page["Applications"])
            assert page["NextOffset"] == (next_offset if next_offset < expected["Count"] else None)
            offset = page["NextOffset"]
            pages += 1
        assert rows == expected["Applications"], case["label"]
        ids = [row["AppId"] for row in rows]
        assert ids == sorted(set(ids))
        print(f'{case["label"]}: {len(rows)} matches, {pages} pages, full CLI/MCP evidence parity')

    expected = cli(command, "search", {})
    past_end = expected["Count"] + 1
    assert client.result("search_applications", {"offset": past_end, "pageSize": page_size}) == {
        **expected, "Applications": [], "Offset": past_end, "PageSize": page_size, "NextOffset": None,
    }

    for case in fixture["details"]:
        arguments = case["arguments"]
        detail = client.result("get_application", arguments)
        assert detail == cli(command, "get", arguments)
        check_expected(detail, case, revision)
        if detail["Count"]:
            assert detail["Applications"][0]["AppId"] == arguments["appId"].lower()
        print(f'exact detail {arguments["appId"]} (includeNonVerified={arguments.get("includeNonVerified", False)}): {detail["Count"]} matches')


def check_expected(result, case, revision):
    if "ids" in case:
        CATALOG["check_contract_result"](result, case, revision)
    else:
        assert result["CatalogRevision"] == revision and result["Count"] == case["count"]


def check_published_protocol(client):
    for arguments in ({"name": ""}, {"name": "  \t"}, {"name": None}, {"scopes": [""]},
                      {"scopes": ["User.Read", "  "]}, {"scopes": [None]}, {"scopes": "Read"},
                      {"pageSize": 0}, {"pageSize": 101}, {"pageSize": 1.5}, {"offset": -1},
                      {"offset": 2147483648}, {"tenancyEvidence": "invalid"}, {"typo": True}):
        assert client.call("search_applications", arguments)["error"]["code"] == -32602, arguments
    for arguments in ({}, {"appId": "00000001"}, {"appId": "0000000100000000c000000000000000"},
                      {"appId": "00000001-0000-0000-c000-000000000000", "name": "unexpected"}):
        assert client.call("get_application", arguments)["error"]["code"] == -32602, arguments
    first = client.result("search_applications", {})
    assert first["PageSize"] == 25 and first["NextOffset"] == len(first["Applications"]) == 25
    empty = client.result("search_applications", {"offset": 2147483647})
    assert empty["Count"] == 2066 and empty["NextOffset"] is None and empty["Applications"] == []
    print("18 invalid calls rejected; default and past-end pagination passed")


def check_protocol(executable, snapshot, revision):
    a1 = CATALOG
    a1["fixture"](snapshot, [(a1["RESOURCE"], ["Sample.Read"])])
    client_id = "22222222-2222-2222-2222-222222222222"

    def command(operation):
        return [*executable, "catalog", operation, "--snapshot", str(snapshot), "--revision", revision]

    def exchange(label, messages, *options):
        server = command("mcp") + ["--authorized-client-id", client_id, *options]
        stdin = "\n".join(message if isinstance(message, str) else json.dumps(message)
                          for message in messages) + "\n"
        process = run_bounded(label, server, input=stdin, capture_output=True, text=True,
                              encoding="utf-8", timeout=10, check=True)
        assert not process.stderr, process.stderr
        responses = [json.loads(line) for line in process.stdout.splitlines()]
        assert all(response["jsonrpc"] == "2.0" for response in responses)
        return responses

    def request(method, request_id, **fields):
        return dict(jsonrpc="2.0", method=method, id=request_id, **fields)

    initialized = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    lookup = {"name": "get_application", "arguments": {"appId": a1["APP"]}}
    bad_envelopes = [
        "null", "[]", "{}", '{"jsonrpc":"1.0","method":"ping","id":2}',
        '{"jsonrpc":"2.0","method":7,"id":2}',
        r'{"jsonrpc":"2.0","method":"\ud800","id":2}',
        r'{"jsonrpc":"2.0","method":"ping","m\u0065thod":"tools/list","id":2}',
        '{"jsonrpc":"2.0","jsonrpc":"2.0","method":"ping","id":2}',
        r'{"jsonrpc":"2.0","method":"ping","id":2,"\u0069d":3}',
        '{"jsonrpc":"2.0","method":"ping","params":{},"params":{},"id":2}',
        *(request("ping", bad_id) for bad_id in (None, False, 1.5, -0.125, [], {}, "\ud800", "\udc00")),
    ]
    errors = [
        ("", None, -32700),
        ('{"jsonrpc":', None, -32700),
        *((message, None, -32600) for message in bad_envelopes),
        (request("initialize", "null-version", params={"protocolVersion": None}), "null-version", -32602),
        (request("initialize", "array", params=[]), "array", -32602),
        (r'{"jsonrpc":"2.0","method":"initialize","id":42,"params":'
         r'{"protocolVersion":"2025-03-26","protocol\u0056ersion":"2025-11-25"}}', 42, -32602),
        (request("initialize", 43, params={"protocolVersion": 42}), 43, -32602),
        (request("tools/list", 44), 44, -32601),
    ]
    responses = exchange("MCP protocol batch", [
        *(message for message, _, _ in errors),
        initialized,
        request("initialize", 45, params={"protocolVersion": "2025-11-25"}),
        dict(initialized, params=[]),
        r'{"jsonrpc":"2.0","method":"notifications/initialized","params":{"\ud800":0}}',
        request("tools/list", 46),
        initialized,
        {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": False}},
        request("ping", "ready \U0001f680"),
        request("ping", 9007199254740993, params={}),
        request("ping", -(2**100)),
        request("ping", 0, params=None),
        request("unknown", 1),
        request("tools/list", 2, params=True),
        request("tools/call", 3, params={"name": False}),
        request("tools/call", 4, params=dict(lookup, arguments=[])),
        '{"jsonrpc":"2.0","method":"tools/call","id":5,'
        '"params":{"name":"get_application","arguments":{},"arguments":{}}}',
        request("tools/list", 6, params={"_meta": {"progressToken": "example"}}),
        request("tools/call", 7, params=lookup),
        request("tools/call", 8, params={"name": "plan_token_request", "arguments": {
            "resourceId": a1["RESOURCE"], "scopes": ["Sample.Read"],
        }}),
    ])
    expected = [(request_id, code) for _, request_id, code in errors] + [
        (45, None), (46, -32601), ("ready \U0001f680", None), (9007199254740993, None), (-(2**100), None),
        (0, -32602), (1, -32601), (2, -32602), (3, -32602), (4, -32602),
        (5, -32602), (6, None), (7, None), (8, None),
    ]
    assert [(response["id"], response.get("error", {}).get("code"))
            for response in responses] == expected, responses
    for response in responses:
        assert set(response) == {"jsonrpc", "id", "error" if "error" in response else "result"}, response
    assert responses[len(errors)]["result"]["protocolVersion"] == "2025-11-25"
    tools, detail, plan = (response["result"] for response in responses[-3:])
    assert {tool["name"] for tool in tools["tools"]} == {
        "search_applications", "get_application", "plan_token_request",
    }
    expected_detail = cli(command, "get", lookup["arguments"])
    assert expected_detail["Count"] == 1
    assert detail["structuredContent"] == expected_detail
    assert plan["structuredContent"] == {
        "SchemaVersion": 1, "CatalogRevision": revision, "Script": "./scripts/Invoke-TokenForge.ps1",
        "Parameters": {"Action": "Token", "ClientId": client_id, "ResourceId": a1["RESOURCE"],
                       "Scope": ["Sample.Read"]},
        "RequiredLocalParameters": ["StatePath"],
    }
    for result in (detail, plan):
        assert json.loads(result["content"][0]["text"]) == result["structuredContent"]

    search = next(tool for tool in tools["tools"] if tool["name"] == "search_applications")
    lookup_tool = next(tool for tool in tools["tools"] if tool["name"] == "get_application")
    assert "EvidenceSummary" not in lookup_tool["description"]
    assert "MatchedNames" in search["inputSchema"]["properties"]["projection"]["description"]
    projection = search["inputSchema"]["properties"]["projection"]
    assert projection["enum"] == ["full", "compact"] and projection["default"] == "full"
    compact = {"name": search["name"], "arguments": {"projection": "compact"}}
    modern = exchange("MCP projection arguments", [
        request("initialize", 1, params={"protocolVersion": "2025-11-25"}),
        initialized,
        request("tools/call", 2, params=compact),
        *(request("tools/call", index, params=dict(compact, arguments={"projection": value}))
          for index, value in enumerate(("COMPACT", "", True, None), start=3)),
    ])
    assert all(response["error"]["code"] == -32602 for response in modern[2:])
    compact_result = modern[1]["result"]
    assert json.loads(compact_result["content"][0]["text"]) == compact_result["structuredContent"]

    legacy_requests = [
        request("initialize", 1, params={"protocolVersion": "2025-03-26"}),
        initialized,
        request("tools/call", 2, params=lookup),
        request("tools/call", 3, params=compact),
    ]
    legacy = exchange("MCP legacy protocol batch", legacy_requests)
    assert legacy[0]["result"]["protocolVersion"] == "2025-03-26"
    assert legacy[1]["result"] == {"content": detail["content"]}
    assert legacy[2]["result"] == {"content": compact_result["content"]}
    assert exchange("MCP legacy structured-only fallback", legacy_requests, "--structured-catalog-results") == legacy

    for version in ("2025-06-18", "2025-11-25"):
        query = [
            request("initialize", 1, params={"protocolVersion": version}),
            initialized,
            request("tools/list", 2),
            request("tools/call", 3, params=lookup),
            request("tools/call", 4, params=compact),
            request("tools/call", 5, params=dict(compact, arguments={})),
            request("tools/call", 6, params=dict(lookup, arguments={})),
            request("tools/call", 7, params={"name": "plan_token_request", "arguments": {
                "resourceId": a1["RESOURCE"], "scopes": ["Sample.Read"],
            }}),
        ]
        default = exchange("MCP default catalog results", query)
        lean = exchange("MCP structured-only catalog results", query, "--structured-catalog-results")
        assert lean[:2] == default[:2] and lean[5:] == default[5:]
        for original, streamlined in zip(default[2:5], lean[2:5]):
            data = original["result"]["structuredContent"]
            assert json.loads(original["result"]["content"][0]["text"]) == data
            assert streamlined["result"] == {"content": [], "structuredContent": data}
    print("Synthetic MCP: error codes, ID correlation, notification silence, recovery, and legacy payloads passed")

    a1["contract_fixture"](snapshot)
    verified = "abcdef00-0000-0000-0000-000000000001"
    large = "abcdef00-0000-0000-0000-000000000002"
    ids = [a1["SYNTHETIC_NON_VERIFIED"], large, a1["OTHER"], verified, verified.upper()]
    evidence_path = snapshot / "applications.verified-evidence.json"
    evidence = json.loads(evidence_path.read_bytes())
    nested = "leaf"
    for _ in range(59):
        nested = [nested]
    evidence["Applications"][verified]["Extra"] = nested
    evidence["Applications"][large]["Extra"] = "x" * 220_000
    evidence_path.write_text(json.dumps(evidence), encoding="utf-8")

    def batch(request_id, arguments):
        return request("tools/call", request_id, params={"name": "get_applications", "arguments": arguments})

    def payload(response, protocol, mode):
        result = response["result"]
        if mode:
            assert result["content"] == []
            return result["structuredContent"]
        data = json.loads(result["content"][0]["text"])
        if protocol == "2025-03-26":
            assert "structuredContent" not in result
        else:
            assert result["structuredContent"] == data
        return data

    expected = {}
    for include in (False, True):
        singles = {app_id: cli(command, "get", {"appId": app_id, "includeNonVerified": include})
                   for app_id in dict.fromkeys(value.lower() for value in ids)}
        expected[include] = [
            {"AppId": value.lower(), "Application": next(iter(singles[value.lower()]["Applications"]), None)}
            for value in ids
        ]

    modes = [("2025-03-26", [])] + [
        (protocol, mode)
        for protocol in ("2025-06-18", "2025-11-25")
        for mode in ([], ["--structured-catalog-results"])
    ]
    for protocol, mode in modes:
        query = [
            request("initialize", 1, params={"protocolVersion": protocol}),
            initialized,
            request("tools/list", 2),
            batch(3, {"appIds": ids}),
            batch(4, {"appIds": ids, "includeNonVerified": True}),
            *(batch(index, arguments) for index, arguments in enumerate(
                ({}, {"appIds": []}, {"appIds": [None]}, {"appIds": [verified, "bad-id"]},
                 {"appIds": [verified] * 26}, {"appIds": [large] * 25},
                 {"appIds": ids, "includeNonVerified": None}), start=5)),
            batch(12, {"appIds": [a1["OTHER"]] * 25}),
            request("ping", 13),
        ]
        replies = exchange("MCP batch lookups", query, "--batch-catalog-lookups", *mode)
        tool, = [tool for tool in replies[1]["result"]["tools"] if tool["name"] == "get_applications"]
        schema = tool["inputSchema"]["properties"]["appIds"]
        assert (schema["minItems"], schema["maxItems"]) == (1, 25)
        for response, include in zip(replies[2:4], (False, True), strict=True):
            data = payload(response, protocol, mode)
            assert data == {"SchemaVersion": 1, "CatalogRevision": revision, "Results": expected[include]}
        assert all(response["error"]["code"] == -32602 for response in replies[4:-2])
        assert "4 MiB" in replies[-4]["error"]["message"]
        limit = payload(replies[-2], protocol, mode)
        assert limit["Results"] == [{"AppId": a1["OTHER"], "Application": None}] * 25
        assert replies[-1]["result"] == {}
    disabled = exchange("MCP batch lookups disabled", query[:4])
    assert all(tool["name"] != "get_applications" for tool in disabled[1]["result"]["tools"])
    assert disabled[-1]["error"]["code"] == -32602
    print("Opt-in MCP batch order, evidence parity, limits, and protocol modes passed")

    single = cli(command, "get", {"appId": verified})
    query = [
        request("tools/call", 2, params={"name": "get_application", "arguments": {"appId": verified}}),
        *(request("tools/call", index, params={
            "name": "search_applications", "arguments": {"appId": verified, "projection": projection},
        }) for index, projection in ((3, "full"), (4, "compact"))),
        request("ping", 5),
    ]
    for protocol, mode in modes:
        replies = exchange("MCP nested evidence parity", [
            request("initialize", 1, params={"protocolVersion": protocol}), initialized, *query,
        ], *mode)
        assert payload(replies[1], protocol, mode) == single
        full = {**single, "Offset": 0, "PageSize": 25, "NextOffset": None}
        assert payload(replies[2], protocol, mode) == full
        compact = payload(replies[3], protocol, mode)
        assert compact["Applications"][0]["VerificationEvidence"]["Extra"] == nested
        assert compact["Applications"][0]["MatchedNames"] == ["Alternate Name", "Synthetic App"]
        assert "MatchingEvidence" not in compact["Applications"][0]
        assert replies[4]["result"] == {}

    # A source object can fit the input limit while its standalone result wrapper exceeds it.
    evidence["Applications"][verified]["Extra"] = [[nested]]
    evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
    for protocol, mode in modes:
        replies = exchange("MCP response serialization recovery", [
            request("initialize", 1, params={"protocolVersion": protocol}), initialized, *query,
        ], *mode)
        assert [(response["id"], response["error"]) for response in replies[1:4]] == [
            (index, {"code": -32603, "message": "Catalog response could not be serialized."})
            for index in (2, 3, 4)
        ]
        assert replies[4]["result"] == {}
    print("MCP nested evidence parity and session continuity passed")


def check_snapshot(executable, directory, fixture, *, published, trust_options=()):
    def command(operation):
        return [*executable, "catalog", operation, "--snapshot", directory, "--revision", fixture["revision"], *trust_options]

    with subprocess.Popen(command("mcp"), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          bufsize=0) as process:
        try:
            client = Client(process)
            initialize_client(client)
            check_queries(command, client, fixture, page_size=100 if published else 2)
            if published:
                check_published_protocol(client)
            process.stdin.close()
            try:
                assert process.wait(timeout=5) == 0
            except subprocess.TimeoutExpired:
                raise TimeoutError("MCP shutdown timed out after 5s") from None
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()


def check_transport_budget(executable, snapshot, revision):
    limit = 8 * 1024 * 1024
    app, resource = CATALOG["APP"], CATALOG["RESOURCE"]
    CATALOG["fixture"](snapshot, [(resource, ["Sample.Read"])])
    evidence_path = snapshot / "applications.verified-evidence.json"
    evidence = json.loads(evidence_path.read_bytes())
    applications_path = snapshot / "applications.json"
    applications = json.loads(applications_path.read_bytes())
    claim = applications["Applications"][app]["Records"]["Discovery///"]["Attributes"]["SourceClaims"][0]
    name = claim["Name"]
    export_path, manifest_path = snapshot / "scopes.json", snapshot / "trusted.json"
    export = {
        "SchemaVersion": 1,
        "Observations": [],
        "Disclaimer": "Observed scopes are session/tenant dependent, not universal consent or guaranteed API access.",
    }
    export_path.write_bytes((json.dumps(export, indent=2) + "\n").encode("utf-8"))

    def exchange(tool, args, protocol, flags, field, value):
        evidence["Applications"][app]["Extra"] = None if field == "name" else value
        claim["Name"] = value if field == "name" else name
        evidence_path.write_text(json.dumps(evidence), encoding="utf-8")
        applications_path.write_text(json.dumps(applications), encoding="utf-8")
        options = list(flags)
        if tool == "get_scope_evidence":
            manifest_path.write_text(json.dumps({
                "SchemaVersion": 2,
                "CatalogRevision": revision,
                "Files": {name: hashlib.sha256((snapshot / name).read_bytes()).hexdigest() for name in FILES},
                "PublicScopeExportSha256": hashlib.sha256(export_path.read_bytes()).hexdigest(),
            }), encoding="utf-8")
            options.extend(["--public-scope-export", export_path, "--trusted-manifest", manifest_path])
        messages = [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": protocol}},
            {"method": "notifications/initialized"},
            {"id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args}},
            {"id": 3, "method": "ping"},
            {"id": 4, "method": "tools/call", "params": {
                "name": "get_application", "arguments": {"appId": CATALOG["OTHER"]},
            }},
        ]
        stdin = b"".join((json.dumps({"jsonrpc": "2.0", **message}) + "\n").encode() for message in messages)
        run = run_bounded("MCP response byte budget", [
            *executable, "catalog", "mcp", "--snapshot", snapshot, "--revision", revision, *options,
        ], input=stdin, capture_output=True, timeout=15, check=True)
        assert not run.stderr, run.stderr
        frames = run.stdout.splitlines(keepends=True)
        assert len(frames) == 4 and all(frame.endswith(b"\n") for frame in frames)
        assert json.loads(frames[2]) == {"jsonrpc": "2.0", "id": 3, "result": {}}
        followup = json.loads(frames[3])
        assert followup["id"] == 4 and len(frames[3]) < 1024
        followup_result = followup["result"]
        empty = followup_result.get("structuredContent")
        if empty is None:
            empty = json.loads(followup_result["content"][0]["text"])
        assert empty == {"SchemaVersion": 1, "CatalogRevision": revision, "Count": 0, "Applications": []}
        response = json.loads(frames[1])
        assert response["id"] == 2
        return len(frames[1]), response

    modern, legacy = "2025-11-25", "2025-03-26"
    structured_only = ["--structured-catalog-results"]
    batching = ["--batch-catalog-lookups"]
    # A supplementary character straddles the segmented UTF-16 write boundary.
    unicode_name = "x" * 223 + "🧭 Café 東京"
    _, unicode_reply = exchange("search_applications", {"projection": "compact"}, modern, [],
                                "name", unicode_name)
    unicode_result = unicode_reply["result"]
    assert json.loads(unicode_result["content"][0]["text"]) == unicode_result["structuredContent"]
    assert unicode_result["structuredContent"]["Applications"][0]["MatchedNames"] == [unicode_name]

    for tool, arguments, protocol, flags, field, item in (
        ("search_applications", {"projection": "full"}, modern, [], "extra", "x"),
        ("search_applications", {"projection": "compact"}, modern, [], "extra", "x"),
        ("search_applications", {"projection": "compact"}, modern, [], "name", "x"),
        ("get_application", {"appId": app}, legacy, [], "extra", "x"),
        ("get_application", {"appId": app}, modern, structured_only, "extra", "x"),
        ("get_application", {"appId": app}, modern, structured_only, "many", ["small observation" * 6]),
        ("get_applications", {"appIds": [app]}, modern, batching, "extra", '"'),
        ("get_scope_evidence", {"appId": app, "resourceId": resource}, modern, structured_only, "extra", "x"),
    ):
        first, small = exchange(tool, arguments, protocol, flags, field, item)
        second, _ = exchange(tool, arguments, protocol, flags, field, item * 2)
        assert "result" in small
        per_item = second - first
        assert per_item > 0

        count = 1 + (limit - first) // per_item
        size, accepted = exchange(tool, arguments, protocol, flags, field, item * count)
        assert size == first + (count - 1) * per_item <= limit, (tool, field, size)
        result = accepted["result"]
        data = result.get("structuredContent")
        if result["content"]:
            text = json.loads(result["content"][0]["text"])
            assert data is None or text == data
            if data is None:
                data = text
        if tool == "get_applications":
            row = data["Results"][0]["Application"]
        else:
            row = data.get("PublishedClaims", data)["Applications"][0]
        if field == "name":
            assert row["MatchedNames"] == [item * count]
        else:
            assert row["VerificationEvidence"]["Extra"] == item * count

        size, refused = exchange(tool, arguments, protocol, flags, field, item * (count + 1))
        assert size < 1024 and refused["error"]["code"] == -32603, (tool, size)
        assert refused["error"]["message"].startswith("Catalog response exceeds 8 MiB.")

    _, oversized_row = exchange("get_applications", {"appIds": [app]}, modern, batching + structured_only, "extra",
                                "x" * (4 * 1024 * 1024))
    assert oversized_row["error"]["code"] == -32602
    assert oversized_row["error"]["message"].startswith("Batch result exceeds 4 MiB.")
    print("MCP transport byte budget, complete replies, and subsequent pings passed")


def main():
    arguments = sys.argv[1:]
    synthetic_only = arguments[:1] == ["--synthetic-only"]
    executable = arguments[1:] if synthetic_only else arguments
    if not executable:
        raise SystemExit("Usage: python3 tests/PublishedCatalogMcp.test.py [--synthetic-only] <tokenforge command...>")
    fixture = None if synthetic_only else json.loads(FIXTURE.read_bytes())
    revision = "0" * 40 if fixture is None else fixture["revision"]
    with tempfile.TemporaryDirectory(prefix="tokenforge mcp smoke ") as directory:
        check_protocol(executable, Path(directory), revision)
    with tempfile.TemporaryDirectory(prefix="tokenforge mcp budget ") as directory:
        check_transport_budget(executable, Path(directory), revision)
    with tempfile.TemporaryDirectory() as directory:
        synthetic = CATALOG["contract_fixture"](Path(directory))
        check_snapshot(executable, directory, synthetic, published=False)
    if synthetic_only:
        print("Synthetic MCP smoke passed")
        return
    git_env = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="")
    with tempfile.TemporaryDirectory() as directory:
        for filename in FILES:
            data = run_bounded(f"read pinned catalog blob {filename}",
                               ["git", "--no-replace-objects", "show", f"{revision}:{filename}"],
                               env=git_env, stdout=subprocess.PIPE, check=True).stdout
            (Path(directory) / filename).write_bytes(data)

        check_snapshot(executable, directory, fixture, published=True)
    print(f"A2 passed at {revision}")


if __name__ == "__main__":
    main()
