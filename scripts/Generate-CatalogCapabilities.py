"""Check the offline catalog contracts and refresh only the marked A1 comparison."""

import argparse
import difflib
import hashlib
import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True  # A read-only drift check must leave the checkout clean.
sys.path.insert(0, str(ROOT / "python/src"))
from tokenforge_catalog import CatalogResultError, PublishedCatalog  # noqa: E402

DOCUMENT = ROOT / "docs/a1-catalog-search.md"
START = "<!-- BEGIN generated catalog capabilities -->"
END = "<!-- END generated catalog capabilities -->"
SNAPSHOT = ROOT / "docs/examples/catalog"
MANIFEST = SNAPSHOT.with_name("catalog-trusted.json")
REVISION = "0123456789abcdef0123456789abcdef01234567"
APP = "abcdef00-0000-0000-0000-000000000002"
RESOURCE = "abcdef00-0000-0000-0000-000000000099"
PAGE, IDS, BATCH = 100, 100, 25
FILTERS, LENGTH = 64, 256
BATCH_FLAG = "--batch-catalog-lookups"
CMDLET = "Find-TokenForgeApplicationEvidence"


def require(condition: bool, label: str) -> None:
    if not condition:
        raise ValueError(f"Catalog contract failed: {label}")


def scope_fixture(directory: Path) -> tuple[Path, Path]:
    export = directory / "scopes.json"
    public = json.loads((ROOT / "tests/fixtures/publication/public-canary/scopes.json").read_bytes())
    public["Observations"] = [dict(
        ClientId=APP, ResourceId=RESOURCE, ObservedAt="2026-10-05T08:00:00Z",
        Scopes=["Observed.Read"], Evidence="AnonymousTenantTokenObservation", SignatureValidated=False,
    )]
    export.write_text(json.dumps(public), encoding="utf-8")
    manifest = directory / "manifest.json"
    data = json.loads(MANIFEST.read_bytes())
    data.update(SchemaVersion=2, PublicScopeExportSha256=hashlib.sha256(export.read_bytes()).hexdigest())
    manifest.write_text(json.dumps(data), encoding="utf-8")
    return manifest, export


@dataclass
class Probe:
    cli: list[str]
    method: str
    python: dict
    powershell: dict
    tool: str
    arguments: dict
    reject: bool = False


def search(size: int, offset: int = 0) -> Probe:
    return Probe(
        ["search", "--name", "Example", "--projection", "compact", "--page-size", str(size),
         "--offset", str(offset)],
        "search", dict(name="Example", projection="compact", page_size=size, offset=offset),
        dict(Name="Example", Projection="Compact", PageSize=size, Offset=offset),
        "search_applications", dict(name="Example", projection="compact", pageSize=size, offset=offset),
        not 1 <= size <= PAGE,
    )


def applications(count: int) -> Probe:
    ids = [APP] * count
    return Probe(["get-many"] + ["--id", APP] * count, "get_applications", dict(app_ids=ids),
                 dict(AppIds=ids), "get_applications", dict(appIds=ids), not 1 <= count <= BATCH)


def scopes(count: int, export: Path) -> Probe:
    pairs = [f"{APP}/{RESOURCE}"] * count
    return Probe(
        ["get-scope-many"] + ["--pair", f"{APP}/{RESOURCE}"] * count,
        "get_scope_evidence_batch", dict(pairs=[(APP, RESOURCE)] * count, public_scope_export=export),
        dict(ScopePairs=pairs, PublicScopeExportPath=str(export)),
        "get_scope_evidence_batch", dict(pairs=[dict(appId=APP, resourceId=RESOURCE)] * count),
        not 1 <= count <= BATCH,
    )


def run(command, data=""):
    return subprocess.run(command, input=data, capture_output=True, text=True, timeout=60, cwd=ROOT)


def native(command, reject=False):
    result = run(command)
    if reject:
        require(result.returncode == 1 and not result.stdout
                and json.loads(result.stderr)["Code"] == "OperationFailed", command[2])
        return None
    require(result.returncode == 0, f"{command[2]}: {result.stderr}")
    return json.loads(result.stdout)


def check_python(catalog, probes, expected):
    for case, result in zip(probes, expected, strict=True):
        try:
            actual = getattr(catalog, case.method)(**case.python)
        except ValueError as error:
            require(case.reject and not isinstance(error, CatalogResultError), case.method)
        else:
            require(not case.reject and actual == result, case.method)


# One fresh module import. Keep PowerShell parameter binding and result arrays intact.
POWERSHELL = r"""
$ErrorActionPreference = 'Stop'
Import-Module ./src/TokenForge/TokenForge.psd1
$inputData = [Console]::In.ReadToEnd() | ConvertFrom-Json -AsHashtable
$common = $inputData.common
foreach ($case in $inputData.cases) {
    $params = $case.params
    try {
        $value = & $inputData.cmdlet @common @params
        ConvertTo-Json -InputObject $value -Compress -Depth 40
    } catch [System.Management.Automation.ParameterBindingException] {
        if (!$case.reject) { throw }
        'null'
    }
}
"""


def check_powershell(executable, probes, expected, manifest):
    common = dict(SnapshotPath=str(SNAPSHOT), CatalogRevision=REVISION, NativeExecutablePath=str(executable))
    cases = []
    for p in probes:
        pin = manifest if "PublicScopeExportPath" in p.powershell else MANIFEST
        cases.append(dict(params=dict(p.powershell, TrustedManifestPath=str(pin)), reject=p.reject))
    results = list(expected)
    for count, length in [(1, 1), (FILTERS, LENGTH), (FILTERS + 1, 1), (1, LENGTH + 1), (0, 1)]:
        reject = not (1 <= count <= FILTERS and length <= LENGTH)
        cases.append(dict(params=dict(TrustedManifestPath=str(MANIFEST), Scope=["x" * length] * count), reject=reject))
        results.append(None if reject else dict(SchemaVersion=1, CatalogRevision=REVISION, Count=0, Applications=[]))
    data = json.dumps(dict(common=common, cases=cases, cmdlet=CMDLET))
    process = run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", POWERSHELL], data)
    require(process.returncode == 0, process.stderr)
    for case, line, result in zip(cases, process.stdout.splitlines(), results, strict=True):
        require(json.loads(line) == result, f"PowerShell {list(case['params'])}")


def check_mcp(command, probes, expected, tools):
    version = "2025-11-25"
    messages = [
        dict(id=1, method="initialize", params=dict(protocolVersion=version, capabilities={},
                                                   clientInfo=dict(name="matrix", version="1"))),
        dict(method="notifications/initialized"),
        dict(id=2, method="tools/list"),
    ]
    for index, case in enumerate(probes, 3):
        messages.append(dict(id=index, method="tools/call", params=dict(name=case.tool, arguments=case.arguments)))
    data = "".join(json.dumps(dict(jsonrpc="2.0", **m)) + "\n" for m in messages)
    process = run(command, data)
    require(process.returncode == 0 and not process.stderr, f"MCP startup: {process.stderr}")
    frames = list(map(json.loads, process.stdout.splitlines()))
    require([f["id"] for f in frames] == list(range(1, len(messages))), "MCP response IDs")
    require(frames[0]["result"]["protocolVersion"] == version, "MCP initialization")
    require({t["name"] for t in frames[1]["result"]["tools"]} == tools, "MCP tools/list")
    for case, frame, result in zip(probes, frames[2:], expected, strict=True):
        if case.reject:
            require(frame["error"]["code"] == -32602, case.tool)
            continue
        if case.tool == "get_applications":
            rows = [dict(AppId=r["AppId"], Application=r["Result"]["Applications"][0]) for r in result["Results"]]
            result = dict(result, Results=rows)
        elif case.tool == "get_scope_evidence_batch":
            result = dict(result, Results=[r["Result"] for r in result["Results"]])
        require(frame["result"]["structuredContent"] == result, case.tool)


def check_cli(base, options, case):
    # get-many accepts larger batches than any of its clients.
    if len(case.python.get("app_ids", [])) > BATCH and case.reject:
        return None
    result = native([*base, *case.cli, *options], case.reject)
    if case.reject:
        return None
    require(result["CatalogRevision"] == REVISION, case.method)
    if case.method == "check":
        require(result["Succeeded"] and result["ManifestValidated"]
                and result["VerifiedApplicationCount"] == 3, "check")
    elif case.method == "search":
        offset, size = case.arguments["offset"], case.arguments["pageSize"]
        names = ["Example Calendar", "Example Notes"][offset:offset + size]
        require(result["Count"] == 2 and result["PageSize"] == size and result["Offset"] == offset
                and result["NextOffset"] == (1 if offset + size == 1 else None)
                and [a["MatchedNames"] for a in result["Applications"]] == [[n] for n in names], "page")
    elif case.method == "get_application":
        require(result["Count"] == 1 and result["Applications"][0]["AppId"] == APP, "lookup")
    else:
        requested = case.arguments["pairs" if "pairs" in case.arguments else "appIds"]
        require([r["AppId"] for r in result["Results"]] == [APP] * len(requested), case.method)
    return result


def exercise(executable: Path, directory: Path) -> str:
    manifest, export = scope_fixture(directory)
    check = Probe(["check"], "check", {}, {"Check": True}, "", {})
    exact = Probe(["get", "--id", APP], "get_application", dict(app_id=APP),
                  dict(Lookup=True, AppId=APP), "get_application", dict(appId=APP))
    single = Probe(["get", "--id", APP, "--resource", RESOURCE], "", {}, {},
                   "get_scope_evidence", dict(appId=APP, resourceId=RESOURCE))
    first, apps, pairs = search(1), applications(1), scopes(1, export)
    probes = [check, first, search(1, 1), search(PAGE), search(0), search(PAGE + 1), exact,
              apps, applications(BATCH), applications(0), applications(BATCH + 1)]
    scoped = [pairs, scopes(BATCH, export), scopes(0, export), scopes(BATCH + 1, export)]

    base = [executable, "catalog"]
    common = ["--snapshot", SNAPSHOT, "--revision", REVISION, "--trusted-manifest"]
    options = [*common, MANIFEST]
    pinned = [*common, manifest, "--public-scope-export", export]
    results = [check_cli(base, options, case) for case in probes]
    scope_results = [check_cli(base, pinned, case) for case in scoped]
    maximum = native([*base, *applications(IDS).cli, *options])
    require(len(maximum["Results"]) == IDS, "native ID limit")
    native([*base, *applications(IDS + 1).cli, *options], reject=True)
    detail = native([*base, *single.cli, *pinned])
    require(detail == scope_results[0]["Results"][0]["Result"]
            and detail["AnonymousObservations"][0]["Scopes"] == ["Observed.Read"], "single scope pair")

    for pin, cases, expected in [(MANIFEST, probes, results), (manifest, scoped, scope_results)]:
        catalog = PublishedCatalog(SNAPSHOT, REVISION, executable=executable, trusted_manifest=pin)
        check_python(catalog, cases, expected)
    check_powershell(executable, probes + scoped, results + scope_results, manifest)

    # MCP validates at startup. Exercise both sides of each tool discovery gate.
    server = [*base, "mcp"]
    failed = run([*server, *common, directory / "missing.json"])
    require(failed.returncode == 1 and not failed.stdout
            and json.loads(failed.stderr)["Reason"] == "MissingCatalogInput", "MCP missing manifest")
    basic = {first.tool, exact.tool}
    check_mcp([*server, *options], [], [], basic)
    check_mcp([*server, *options, BATCH_FLAG], probes[1:], results[1:], basic | {apps.tool})
    check_mcp([*server, *pinned], [single], [detail], basic | {single.tool})
    check_mcp([*server, *pinned, BATCH_FLAG], scoped, scope_results, basic | {single.tool, apps.tool, pairs.tool})
    return comparison(check, first, exact, apps, single, pairs)


def comparison(check, search, exact, apps, single, pairs):
    def switches(probe):
        return " ".join(f"-{name}" for name in probe.powershell if not name.endswith("Path"))

    return f"""| Operation | Native CLI | Python | PowerShell | MCP |
| --- | --- | --- | --- | --- |
| Validate inputs only | `catalog {check.cli[0]}` | `PublishedCatalog.{check.method}()` | `{CMDLET} {switches(check)}` | Checked at startup |
| Search a compact page, 1–{PAGE} entries | `{search.cli[0]} --projection compact --page-size` | `{search.method}(projection="compact", page_size=…)` | `-Projection Compact -PageSize` | `{search.tool}` with `projection` and `pageSize` |
| Exact application | `{' '.join(exact.cli[:2])}` | `{exact.method}` | `{switches(exact)}` | `{exact.tool}` |
| Application batch | `{apps.cli[0]}`, 1–{IDS} IDs | `{apps.method}`, 1–{BATCH} | `{switches(apps)}`, 1–{BATCH} | `{apps.tool}`, 1–{BATCH} |
| Single scope pair | `{single.cli[0]} --id … --resource …` | One-pair batch | One-pair batch | `{single.tool}` |
| Scope batch, 1–{BATCH} pairs | `{pairs.cli[0]}` | `{pairs.method}` | `{switches(pairs)}` | `{pairs.tool}` |

PowerShell search accepts 1–{FILTERS} filters when you supply `-Scope`, each up to
{LENGTH} characters. Search filters published claims. To retrieve observations,
use a [pinned scope input](#look-up-dated-anonymous-scope-evidence).
Start [MCP](a2-catalog-mcp.md#tool-reference) with `{BATCH_FLAG}`
to enable either batch tool."""


def update(path: Path, table: str, write: bool) -> int:
    original = path.read_text(encoding="utf-8")
    require(original.count(START) == original.count(END) == 1 and original.index(START) < original.index(END),
            "expected one ordered pair of matrix markers")
    current = original.split(START)[0] + START + "\n" + table + "\n" + END + original.split(END)[1]
    if current == original:
        return 0
    if write:
        path.write_text(current, encoding="utf-8")
        return 0
    sys.stderr.writelines(difflib.unified_diff(original.splitlines(True), current.splitlines(True),
                                               fromfile=path.name, tofile="checked matrix"))
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path, help="trusted native tokenforge binary")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="fail on documentation drift without writing")
    mode.add_argument("--write", action="store_true", help="refresh the marked comparison")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="catalog matrix ") as scratch:
        table = exercise(args.executable.resolve(strict=True), Path(scratch))
    return update(DOCUMENT, table, args.write)


if __name__ == "__main__":
    sys.exit(main())
