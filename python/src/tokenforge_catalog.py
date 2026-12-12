"""Read-only Python bindings for the TokenForge published catalog CLI."""

import io
import json
import os
import queue
import re
import subprocess
import threading
import time


_MAX_STDOUT_BYTES = 128 * 1024 * 1024
_MAX_STDERR_BYTES = 64 * 1024
_TIMEOUT_SECONDS = 30


class CatalogResultError(ValueError):
    """The native executable returned an invalid or unsupported result."""


def _run_catalog(command):
    # Anonymous pipes cannot be selected on Windows. Each reader owns its pipe
    # and reports only completion or failure, never a backlog of output chunks.
    stdout = io.BytesIO()
    stderr = io.BytesIO()
    completed = queue.Queue()
    stopped = threading.Event()

    def drain(pipe, buffer, limit, truncate):
        try:
            with pipe:
                while not stopped.is_set():
                    remaining = limit - buffer.tell()
                    size = 32768 if truncate else min(32768, remaining + 1)
                    chunk = pipe.read(size)
                    if not chunk:
                        break
                    if not truncate and len(chunk) > remaining:
                        raise CatalogResultError(
                            f"Catalog result exceeds {limit} bytes. Try a smaller search page."
                        )
                    buffer.write(chunk[:remaining])
        except Exception as exc:
            completed.put(exc)
        else:
            completed.put(None)

    timeout = _TIMEOUT_SECONDS
    deadline = time.monotonic() + timeout
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    readers = []
    try:
        for args in (
            (process.stdout, stdout, _MAX_STDOUT_BYTES, False),
            (process.stderr, stderr, _MAX_STDERR_BYTES, True),
        ):
            reader = threading.Thread(target=drain, args=args, daemon=True)
            reader.start()
            readers.append(reader)

        for _ in readers:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise queue.Empty
            error = completed.get(timeout=remaining)
            if error is not None:
                raise error
        status = process.wait(timeout=max(0, deadline - time.monotonic()))
        if time.monotonic() > deadline:
            raise subprocess.TimeoutExpired(command, timeout)
    except (queue.Empty, subprocess.TimeoutExpired):
        raise subprocess.TimeoutExpired(
            command, timeout, output=stdout.getvalue() or None, stderr=stderr.getvalue() or None
        ) from None
    finally:
        stopped.set()
        if process.poll() is None:
            process.kill()
        process.wait()
        # An inherited pipe may outlive the direct child. Never wait for its EOF
        # beyond the query deadline.
        for reader in readers:
            reader.join(timeout=min(0.1, max(0, deadline - time.monotonic())))
        for pipe in (process.stdout, process.stderr)[len(readers):]:
            pipe.close()

    if status:
        raise subprocess.CalledProcessError(status, command, stdout.getvalue(), stderr.getvalue())
    return stdout.getvalue()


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
               tenancy_evidence=None, include_non_verified=False, projection="full",
               page_size=None, offset=None):
        """Search with an optional compact projection and bounded page."""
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
        if projection not in ("full", "compact"):
            raise ValueError("projection must be full or compact")
        if projection == "compact":
            options.extend(("--projection", projection))
        if page_size is not None:
            if type(page_size) is not int or not 1 <= page_size <= 100:
                raise ValueError("page_size must be an integer from 1 to 100")
            options.extend(("--page-size", str(page_size)))
        if offset is not None:
            if type(offset) is not int or not 0 <= offset <= 2**31 - 1:
                raise ValueError("offset must be a non-negative 32-bit integer")
            options.extend(("--offset", str(offset)))
        page = None if page_size is None and offset is None else (page_size or 25, offset or 0)
        return self._query("search", options, include_non_verified, page, projection)

    def get_application(self, app_id, *, include_non_verified=False):
        """Return the CLI's v1 result for an exact application ID."""
        return self._query("get", ["--id", app_id], include_non_verified)

    def _query(self, operation, options, include_non_verified, page=None, projection="full"):
        command = [
            self._executable, "catalog", operation, "--snapshot", self._snapshot,
            "--revision", self._revision, *options,
        ]
        if self._trusted_manifest is not None:
            command.extend(("--trusted-manifest", self._trusted_manifest))
        if include_non_verified:
            command.append("--include-non-verified")
        output = _run_catalog(command)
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
                or count < 0
                or not isinstance(applications, list)
                or any(not isinstance(row, dict) for row in applications)):
            raise CatalogResultError("Invalid catalog result envelope")
        if page is None:
            if count != len(applications):
                raise CatalogResultError("Invalid catalog result envelope")
        else:
            size, offset = page
            length = min(size, max(0, count - offset))
            expected_next = offset + length if offset + length < count else None
            next_offset = result.get("NextOffset")
            if (type(result.get("PageSize")) is not int or result["PageSize"] != size
                    or type(result.get("Offset")) is not int or result["Offset"] != offset
                    or len(applications) != length or "NextOffset" not in result
                    or next_offset != expected_next or (next_offset is not None and type(next_offset) is not int)):
                raise CatalogResultError("Invalid catalog page envelope")
        expected, unexpected = (
            ("MatchedNames", "MatchingEvidence") if projection == "compact"
            else ("MatchingEvidence", "MatchedNames")
        )
        if any(not isinstance(row.get(expected), list) or unexpected in row for row in applications):
            raise CatalogResultError("Invalid catalog result projection")
        return result
