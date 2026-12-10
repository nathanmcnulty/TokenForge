#!/usr/bin/env python3
"""Generate a local review record for one ROADtools catalog scope addition."""

import argparse
import difflib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import unquote, urlsplit


TARGET = "roadtx/roadtools/roadtx/firstpartyscopes.json"
UPSTREAM = "https://github.com/dirkjanm/ROADtools"
GUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
SCOPE = r"[A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*"


class Rejected(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON property")
        result[key] = value
    return result


def invalid_constant(value):
    raise Rejected(f"invalid JSON constant {value}")


DECODER = json.JSONDecoder(object_pairs_hook=unique_object, parse_constant=invalid_constant)
WHITESPACE = re.compile(r"[ \t\r\n]*")


def load_record(path):
    data = DECODER.decode(path.read_bytes().decode("utf-8"))
    require(isinstance(data, dict), "expected a JSON object")
    return data


def git_object(repo, *arguments):
    # Ignore inherited Git overrides and prevent lazy fetches from partial clones.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1",
               GIT_ALLOW_PROTOCOL="", GIT_OPTIONAL_LOCKS="0")
    result = subprocess.run(
        ["git", "--no-pager", "-C", str(repo.resolve()), "cat-file", *arguments],
        env=env, capture_output=True, check=False,
    )
    require(result.returncode == 0, "required Git object is unavailable locally")
    return result.stdout


def read_baseline(args):
    require(re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", args.commit),
            "expected a full lowercase commit object ID")
    require(git_object(args.repo, "-t", args.commit) == b"commit\n",
            "pinned Git object must be a commit")
    commit = git_object(args.repo, "commit", args.commit)
    header = f"commit {len(commit)}\0".encode("ascii")
    algorithm = hashlib.sha1 if len(args.commit) == 40 else hashlib.sha256
    require(algorithm(header + commit).hexdigest() == args.commit,
            "pinned commit object ID mismatch")
    ref = f"{args.commit}:{TARGET}"
    require(git_object(args.repo, "-t", ref) == b"blob\n", "target must be a Git blob")
    baseline = git_object(args.repo, "blob", ref)
    require(digest(baseline) == args.baseline_sha256, "baseline SHA-256 mismatch")
    return baseline


def validate_source_url(url):
    error = "expected a public HTTPS source URL without credentials, query, or fragment"
    require(not re.search(r"[\s\x00-\x1f\x7f\\?#]", url), error)
    try:
        parsed = urlsplit(url)
    except ValueError as error:
        raise Rejected("invalid HTTPS authority") from error
    require(parsed.scheme == "https", error)
    authority = re.fullmatch(r"(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]+)(?::[0-9]+)?", parsed.netloc)
    require(authority, "invalid HTTPS authority")
    try:
        port = parsed.port
    except ValueError as error:
        raise Rejected("invalid HTTPS port") from error
    require(port != 0, "invalid HTTPS port")

    host = parsed.hostname.removesuffix(".")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split(".")
        require(len(labels) > 1 and len(host) <= 253 and all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in labels
        ), "invalid or nonpublic HTTPS hostname")
        # Reject legacy numeric IPv4 spellings accepted by some URL consumers.
        require(not re.fullmatch(r"[0-9]+|0x[0-9a-f]*", labels[-1]),
                "invalid or nonpublic HTTPS hostname")
        require(labels[-1] not in {"localhost", "local", "localdomain", "internal",
                                  "lan", "corp", "home", "invalid", "test", "example", "onion", "alt"}
                and labels[-2:] != ["home", "arpa"], "nonpublic HTTPS hostname")
    else:
        if isinstance(address, ipaddress.IPv6Address):
            require(not address.is_site_local, "nonpublic HTTPS IP address")
            address = address.ipv4_mapped or address
        require(address.is_global and not address.is_multicast and not address.is_reserved,
                "nonpublic HTTPS IP address")


def read_evidence(attestation, retained_path, subject):
    require(attestation and retained_path, "exact-claim evidence and retained bytes are required")
    record = load_record(attestation)
    require(record.get("kind") == "public-exact-app-resource-scope",
            "evidence must be a public exact app/resource/scope claim")
    require(record.get("derivation") == "independent-public-source",
            "evidence must attest independent public provenance")
    url = record.get("source_url")
    require(isinstance(url, str) and url == url.strip(), "public evidence source URL is required")
    validate_source_url(url)
    decoded_url = unquote(url).casefold()
    require("roadtools" not in decoded_url and "firstpartyscopes" not in decoded_url,
            "ROADtools-derived evidence is circular")
    require(record.get("subject") == subject, "evidence subject mismatch")
    retained = retained_path.read_bytes()
    require(retained and record.get("sha256") == digest(retained), "retained evidence SHA-256 mismatch")
    reviewer = record.get("reviewer")
    require(record.get("decision") == "accept" and isinstance(reviewer, str) and reviewer.strip(),
            "explicit evidence reviewer acceptance is required")
    return {"kind": record["kind"], "derivation": record["derivation"], "source_url": url,
            "subject": subject, "sha256": record["sha256"], "reviewer": reviewer,
            "decision": record["decision"]}


def property_offset(source, start, key):
    """Find a direct member's value offset in a previously validated JSON object."""
    cursor = WHITESPACE.match(source, start + 1).end()
    while source[cursor] != "}":
        name, end = DECODER.raw_decode(source, cursor)
        colon = WHITESPACE.match(source, end).end()
        value = WHITESPACE.match(source, colon + 1).end()
        if name == key:
            return value
        _, end = DECODER.raw_decode(source, value)
        cursor = WHITESPACE.match(source, end).end()
        if source[cursor] == "}":
            break
        cursor = WHITESPACE.match(source, cursor + 1).end()
    raise Rejected("expected catalog property is missing")


def resource_scopes(source, subject):
    app, resource = (subject[key] for key in ("app_id", "resource_id"))
    catalog = DECODER.decode(source)
    apps = catalog.get("apps") if isinstance(catalog, dict) else None
    require(isinstance(apps, dict) and isinstance(apps.get(app), dict), "app must already exist")
    resources = apps[app].get("scopes")
    require(isinstance(resources, dict) and isinstance(resources.get(resource), list),
            "resource scope list must already exist under this app")
    existing = resources[resource]
    require(all(isinstance(value, str) for value in existing), "resource scope list must contain strings")
    return existing


def add_scope(source, subject, existing):
    app, resource, scope = (subject[key] for key in ("app_id", "resource_id", "scope"))

    cursor = WHITESPACE.match(source).end()
    for key in ("apps", app, "scopes", resource):
        cursor = property_offset(source, cursor, key)

    # Insert only the new array element, preserving all other catalog bytes.
    start = WHITESPACE.match(source, cursor + 1).end()
    if not existing:
        return source[:start] + json.dumps(scope) + source[start:]
    for index in range(len(existing)):
        _, end = DECODER.raw_decode(source, start)
        if index < len(existing) - 1:
            comma = WHITESPACE.match(source, end).end()
            start = WHITESPACE.match(source, comma + 1).end()
    indentation = source[source.rfind("\n", 0, start) + 1:start]
    separator = " "
    if not indentation.strip() and "\n" in source[cursor:start]:
        newline = "\r\n" if source[source.rfind("\n", 0, start) - 1] == "\r" else "\n"
        separator = newline + indentation
    return source[:end] + "," + separator + json.dumps(scope) + source[end:]


def patch_lines(source):
    *complete, last = source.split("\n")
    return [line + "\n" for line in complete] + ([last] if last else [])


def unified_diff(before, after):
    lines = difflib.unified_diff(
        patch_lines(before), patch_lines(after),
        fromfile=f"a/{TARGET}", tofile=f"b/{TARGET}",
    )
    return "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
                   for line in lines)


def make_proposal(args):
    require(re.fullmatch(GUID, args.app_id) and re.fullmatch(GUID, args.resource_id),
            "expected lowercase app and resource UUIDs")
    require(re.fullmatch(SCOPE, args.scope), "invalid exact scope value")
    subject = {"app_id": args.app_id, "resource_id": args.resource_id, "scope": args.scope}
    baseline = read_baseline(args)
    baseline_record = {"upstream": UPSTREAM, "commit": args.commit, "path": TARGET,
                       "sha256": args.baseline_sha256}
    source = baseline.decode("utf-8")
    existing = resource_scopes(source, subject)
    if args.scope in existing:
        return {"status": "no-proposal", "preflight": "already-in-upstream",
                "reason": "exact scope value already exists", "baseline": baseline_record,
                "subject": subject}

    try:
        evidence = read_evidence(args.evidence, args.evidence_bytes, subject)
        corroboration = read_evidence(args.corroboration, args.corroboration_bytes, subject)
        require(evidence["source_url"] != corroboration["source_url"] and
                evidence["sha256"] != corroboration["sha256"],
                "corroboration requires a distinct source URL and distinct retained bytes")
    except (OSError, ValueError, RecursionError) as error:
        return {"status": "no-proposal", "preflight": "insufficient-or-ambiguous-evidence",
                "reason": str(error), "baseline": baseline_record, "subject": subject}

    changed = add_scope(source, subject, existing)
    diff = unified_diff(source, changed)
    binding = {"commit": args.commit, "baseline_sha256": args.baseline_sha256,
               "evidence_sha256": evidence["sha256"],
               "evidence_attestation_sha256": digest(json.dumps(evidence, sort_keys=True).encode("utf-8")),
               "corroboration_sha256": corroboration["sha256"],
               "corroboration_attestation_sha256": digest(
                   json.dumps(corroboration, sort_keys=True).encode("utf-8")),
               "diff_sha256": digest(diff.encode("utf-8"))}

    approval = None
    if args.approval:
        decision = load_record(args.approval)
        reviewer = decision.get("reviewer")
        require(decision.get("decision") == "approve" and isinstance(reviewer, str) and reviewer.strip(),
                "explicit proposal approval is required")
        require(decision.get("binding") == binding, "proposal approval binding mismatch")
        approval = {"decision": "approve", "reviewer": reviewer}
    return {"status": "proposal", "preflight": "eligible-local-draft", "baseline": baseline_record,
            "evidence": evidence, "corroboration": corroboration,
            "binding": binding, "approval": approval, "diff": diff}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    for flag in ("commit", "baseline-sha256", "app-id", "resource-id", "scope"):
        parser.add_argument(f"--{flag}", required=True)
    for flag in ("evidence", "evidence-bytes", "corroboration", "corroboration-bytes", "approval"):
        parser.add_argument(f"--{flag}", type=Path)
    args = parser.parse_args()
    try:
        result = make_proposal(args)
    except (OSError, ValueError, RecursionError) as error:
        print(json.dumps({"status": "no-proposal", "reason": str(error)}))
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "proposal" else 1


if __name__ == "__main__":
    raise SystemExit(main())
