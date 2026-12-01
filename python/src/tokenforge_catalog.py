"""Read-only Python bindings for the TokenForge published catalog CLI."""

import json
import os
import re
import subprocess


class CatalogResultError(ValueError):
    """The native executable returned an invalid or unsupported result."""


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON property")
        result[key] = value
    return result


def _reject_nonstandard_number(_):
    raise ValueError("Invalid JSON number")


class PublishedCatalog:
    """Query a local snapshot using a trusted executable and optional independently trusted manifest."""

    def __init__(self, snapshot, revision, *, executable, trusted_manifest=None):
        if not re.fullmatch(r"[0-9a-fA-F]{40}", revision):
            raise ValueError("Use the full 40-character catalog revision")
        self._revision = revision.lower()
        self._snapshot = os.path.abspath(snapshot)
        self._executable = os.path.abspath(executable)
        self._trusted_manifest = (
            os.path.abspath(trusted_manifest) if trusted_manifest is not None else None
        )

    def search(self, *, app_id=None, name=None, resource_id=None, scopes=(),
               tenancy_evidence=None, include_non_verified=False):
        """Return the CLI's v1 result for the supplied search filters."""
        options = []
        for flag, value in (
            ("--id", app_id),
            ("--name", name),
            ("--resource", resource_id),
            ("--tenancy-evidence", tenancy_evidence),
        ):
            if value is not None:
                options.extend((flag, value))
        if isinstance(scopes, str):
            raise TypeError("Pass scopes as a sequence of scope strings")
        for scope in scopes:
            options.extend(("--scope", scope))
        return self._query("search", options, include_non_verified)

    def get_application(self, app_id, *, include_non_verified=False):
        """Return the CLI's v1 result for an exact application ID."""
        return self._query("get", ["--id", app_id], include_non_verified)

    def _query(self, operation, options, include_non_verified):
        command = [
            self._executable, "catalog", operation, "--snapshot", self._snapshot,
            "--revision", self._revision, *options,
        ]
        if self._trusted_manifest is not None:
            command.extend(("--trusted-manifest", self._trusted_manifest))
        if include_non_verified:
            command.append("--include-non-verified")
        output = subprocess.run(command, capture_output=True, check=True, timeout=30).stdout
        try:
            result = json.loads(
                output.decode("utf-8"),
                object_pairs_hook=_unique_object,
                parse_constant=_reject_nonstandard_number,
            )
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise CatalogResultError("Invalid catalog result JSON") from exc
        if not isinstance(result, dict):
            raise CatalogResultError("Expected a catalog result object")
        version = result.get("SchemaVersion")
        if type(version) is not int or version != 1:
            raise CatalogResultError("Unsupported catalog result schema version")
        count = result.get("Count")
        applications = result.get("Applications")
        if (result.get("CatalogRevision") != self._revision
                or type(count) is not int
                or not isinstance(applications, list)
                or count != len(applications)
                or any(not isinstance(row, dict) for row in applications)):
            raise CatalogResultError("Invalid catalog result envelope")
        return result
