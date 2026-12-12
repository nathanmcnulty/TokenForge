"""Build both Python artifacts and smoke-test their installed wheels on Linux."""

import hashlib
import json
from pathlib import Path
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile


TEST = Path(__file__).resolve()
ARGUMENTS = {
    "appId": "app_id",
    "name": "name",
    "resourceId": "resource_id",
    "scopes": "scopes",
    "tenancyEvidence": "tenancy_evidence",
    "includeNonVerified": "include_non_verified",
}
PIP = ["-I", "-m", "pip", "--isolated", "--disable-pip-version-check", "--no-cache-dir"]


def expect_error(error_type, operation, message):
    try:
        operation()
    except error_type as error:
        assert message in str(error), error
        return error
    raise AssertionError(f"Expected {error_type.__name__}")


def smoke(executable):
    import tokenforge_catalog
    from tokenforge_catalog import CatalogResultError, PublishedCatalog

    assert Path(tokenforge_catalog.__file__).resolve().is_relative_to(sys.prefix)
    contract = runpy.run_path(str(TEST.with_name("PublishedCatalogSearch.test.py")))
    snapshot = Path("Catalogue publié")
    snapshot.mkdir()
    data = contract["contract_fixture"](snapshot)
    catalog = PublishedCatalog(snapshot, data["revision"], executable=executable)
    for cases, query in (
        (data["searches"], catalog.search),
        (data["details"], catalog.get_application),
    ):
        for case in cases:
            options = {ARGUMENTS[key]: value for key, value in case["arguments"].items()}
            if "scopes" in options:
                options["scopes"] = [*options["scopes"], "Read"]
            result = query(**options)
            contract["check_contract_result"](result, case, data["revision"])

    first = catalog.search(page_size=2, projection="compact", include_non_verified=True)
    second = catalog.search(page_size=2, offset=first["NextOffset"], projection="compact", include_non_verified=True)
    expected = data["searches"][1]["ids"]
    assert first["Count"] == second["Count"] == len(expected)
    assert first["NextOffset"] == 2 and second["NextOffset"] is None
    rows = first["Applications"] + second["Applications"]
    assert [row["AppId"] for row in rows] == expected and all("MatchedNames" in row for row in rows)
    assert all("MatchingEvidence" not in row for row in rows)

    ids = [data["details"][0]["arguments"]["appId"].upper(), data["details"][-1]["arguments"]["appId"],
           "00000000-0000-4000-8000-000000000001", data["details"][0]["arguments"]["appId"]]
    for include in (False, True):
        batch = catalog.get_applications(ids, include_non_verified=include)
        assert batch["Results"] == [
            {"AppId": app.lower(), "Result": catalog.get_application(app, include_non_verified=include)}
            for app in ids
        ]

    export = Path("Retained scope export.json")
    manifest = Path("Trusted scope manifest.json")
    resource = contract["RESOURCE"]
    app = ids[0].lower()
    export.write_text(json.dumps({"SchemaVersion": 1,
        "Disclaimer": "Observed scopes are session/tenant dependent, not universal consent or guaranteed API access.",
        "Observations": [{"ClientId": app, "ResourceId": resource, "ObservedAt": "2026-11-22T12:00:00Z",
                          "Scopes": ["Observed.Read"], "Evidence": "AnonymousTenantTokenObservation",
                          "SignatureValidated": False}]}))
    manifest.write_text(json.dumps({"SchemaVersion": 2, "CatalogRevision": data["revision"],
        "Files": {name: hashlib.sha256((snapshot / name).read_bytes()).hexdigest() for name in contract["FILES"]},
        "PublicScopeExportSha256": hashlib.sha256(export.read_bytes()).hexdigest()}))
    public = PublishedCatalog(snapshot, data["revision"], executable=executable, trusted_manifest=manifest)
    scope_pairs = [(app, resource), (ids[2], resource), (app, resource)]
    result = public.get_scope_evidence_batch(scope_pairs, public_scope_export=export, evidence_summary=True)["Results"]
    assert result[0] == result[2] and result[1]["Result"]["AnonymousObservations"] == []
    assert result[0]["Result"]["AnonymousObservations"][0]["Scopes"] == ["Observed.Read"]

    missing = PublishedCatalog("Missing snapshot", data["revision"], executable=executable)
    error = expect_error(subprocess.CalledProcessError, missing.search, "non-zero exit status")
    assert error.returncode > 0

    fake = Path("Réponse synthétique")
    for output, message in (
        ("{", "Invalid catalog result JSON"),
        ('{"SchemaVersion":2}', "Unsupported catalog result schema version"),
        ('{"SchemaVersion":true}', "Unsupported catalog result schema version"),
        ('{"SchemaVersion":1}', "Invalid catalog result envelope"),
    ):
        fake.write_text(f"#!/bin/sh\nprintf '%s' {shlex.quote(output)}\n", encoding="utf-8")
        fake.chmod(0o700)
        bad = PublishedCatalog(snapshot, data["revision"], executable=fake)
        expect_error(CatalogResultError, bad.search, message)

    print(f"Installed smoke passed {len(data['searches'])} searches, "
          f"{len(data['details'])} single lookups, 2 batch comparisons, pinned scope batch and 5 failure cases.", flush=True)


def run(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True)


def check(executable):
    with tempfile.TemporaryDirectory(prefix="tokenforge-python-") as directory:
        root = Path(directory)
        source = root / "source"
        package = TEST.parents[1] / "python"
        shutil.copytree(package, source, ignore=shutil.ignore_patterns(
            "__pycache__", "*.egg-info", "dist", "build",
        ))
        cli_dir = root / "Exécutable natif"
        cli_dir.mkdir()
        cli = cli_dir / executable.name
        shutil.copy2(executable, cli)
        # The Linux native package may carry SQLite as an adjacent library.
        sqlite = executable.with_name("libe_sqlite3.so")
        if sqlite.is_file():
            shutil.copy2(sqlite, cli_dir / sqlite.name)

        direct = root / "direct"
        rebuilt = root / "rebuilt"
        sdist = root / "sdist"
        run(sys.executable, *PIP, "wheel", "--no-index", "--no-deps",
            "--no-build-isolation", "--wheel-dir", direct, ".", cwd=source)
        run(sys.executable, "-I", "-c",
            "from setuptools.build_meta import build_sdist; import sys; build_sdist(sys.argv[1])",
            sdist, cwd=source)
        archive, = sdist.glob("*.tar.gz")
        run(sys.executable, *PIP, "wheel", "--no-index", "--no-deps",
            "--no-build-isolation", "--wheel-dir", rebuilt, archive, cwd=root)

        for wheels in (direct, rebuilt):
            wheel, = wheels.glob("*.whl")
            consumer = root / f"consumer-{wheels.name}"
            consumer.mkdir()
            for file in (TEST, TEST.with_name("PublishedCatalogSearch.test.py")):
                shutil.copyfile(file, consumer / file.name)
            run(sys.executable, "-I", "-m", "venv", "venv", cwd=consumer)
            python = consumer / "venv/bin/python"
            run(python, *PIP, "install", "--no-index", wheel, cwd=consumer)
            relative_cli = Path("..") / cli.relative_to(root)
            run(python, "-I", TEST.name, "--installed", relative_cli, cwd=consumer)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--installed":
        smoke(Path(sys.argv[2]))
    elif len(sys.argv) == 2:
        check(Path(sys.argv[1]).resolve(strict=True))
    else:
        raise SystemExit(f"Usage: {TEST.name} /path/to/native/tokenforge")
