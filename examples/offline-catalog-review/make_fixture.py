"""Create the offline catalog review practice inputs in a new directory."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


EXAMPLES = Path(__file__).resolve().parents[1]
SNAPSHOT = EXAMPLES / "offline-catalog" / "snapshot"
SCRIPTS = EXAMPLES.parent / "scripts"
CLIENT = "00000000-0000-4000-8000-000000000001"
RESOURCE = "00000000-0000-4000-8000-000000000002"
OBSERVED = "2026-01-01T00:00:00Z"


def write_json(path, value):
    raw = json.dumps(value, sort_keys=True, indent=2).encode("utf-8") + b"\n"
    with path.open("xb") as stream:
        stream.write(raw)
    return hashlib.sha256(raw).hexdigest()


def make_fixture(root):
    os.umask(0o077)
    root.mkdir(mode=0o700)
    root = root.resolve()
    catalog = root / "catalog"
    catalog.mkdir()
    # Supply only fixture identity and Git settings to child processes.
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": str(root),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ALLOW_PROTOCOL": "",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "TokenForge Fictional Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": OBSERVED,
        "GIT_COMMITTER_NAME": "TokenForge Fictional Fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_DATE": OBSERVED,
    }

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=catalog, env=env)

    git("init", "--quiet", "--template=", "--object-format=sha1", "--initial-branch=fixture")
    for name in ("applications.json", "applications.non-verified.json", "applications.verified-evidence.json"):
        value = json.loads((SNAPSHOT / name).read_bytes())
        if name == "applications.json":
            value["Applications"][RESOURCE] = {
                "AppId": RESOURCE,
                "Records": {"Discovery///": {"Attributes": {"SourceClaims": [
                    {"SourceName": "fictional-example", "Name": "Paper Lantern API"},
                ]}}},
            }
        elif name == "applications.verified-evidence.json":
            value["Applications"][RESOURCE] = value["Applications"][CLIENT]
        if name == "applications.json":
            for app in value["Applications"].values():
                for claim in app["Records"]["Discovery///"]["Attributes"]["SourceClaims"]:
                    claim.update(Location="https://lantern.example.invalid/catalog", Evidence="Fictional fixture")
        write_json(catalog / name, value)

    (catalog / "scopes").mkdir()
    write_json(catalog / "scopes/chunk-0000.json", {
        "SchemaVersion": 1,
        "Disclaimer": "Observed scopes are session/tenant dependent, not universal consent or guaranteed API access.",
        "Observations": [{
            "ClientId": CLIENT,
            "ResourceId": RESOURCE,
            "ObservedAt": OBSERVED,
            "Scopes": ["Lantern.Read"],
            "Evidence": "AnonymousTenantTokenObservation",
            "SignatureValidated": False,
        }],
    })
    git("add", "--", ".")
    git("commit", "--quiet", "-m", "Create fictional catalog review fixture")
    commit = git("rev-parse", "HEAD").decode("ascii").strip()

    with (root / "baseline.json").open("xb") as stream:
        subprocess.run([
            sys.executable, "-s", "-B", str(SCRIPTS / "Measure-TokenForgeObservedClientAudit.py"),
            "--catalog-repo", str(catalog), "--catalog-commit", commit,
        ], cwd=root, env=env, stdout=stream, check=True)

    readback_pin = write_json(root / "readback.json", {
        "format": "TokenForgeApprovedConfigurationReadback",
        "schemaVersion": 1,
        "catalogCommit": commit,
        "records": [
            {"appId": CLIENT, "observedOn": day, "recordKind": "applicationRegistration",
             "signInAudience": audience}
            for day, audience in (("2026-01-02", "AzureADMyOrg"), ("2026-01-03", "AzureADMultipleOrgs"))
        ],
    })
    write_json(root / "plan.json", {
        "format": "TokenForgeCatalogReviewPlan",
        "schemaVersion": 1,
        "catalogCommit": commit,
        "asOf": "2026-01-04",
        "staleAfterDays": 365,
        "inputs": {"approvedConfigurationReadback": {"file": "readback.json", "sha256": readback_pin}},
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        make_fixture(args.destination)
    except (OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
