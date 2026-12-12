"""Read-only Python bindings for the TokenForge published catalog CLI."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
import io
import json
import os
import re
import subprocess
import sys
import time


_MAX_STDOUT_BYTES = 128 * 1024 * 1024
_MAX_STDERR_BYTES = 64 * 1024
_TIMEOUT_SECONDS = 30
_CLEANUP_SECONDS = 0.25


class CatalogResultError(ValueError):
    """The native executable returned an invalid or unsupported result."""


class _CatalogProtocol(asyncio.SubprocessProtocol):
    def __init__(self):
        self.stdout = io.BytesIO()
        self.stderr = io.BytesIO()
        self.error = None
        self.ready = asyncio.Event()
        self.closed = asyncio.Event()

    def pipe_data_received(self, fd, data):
        if self.ready.is_set():
            return
        if fd == 2:
            self.stderr.write(data[:_MAX_STDERR_BYTES - self.stderr.tell()])
        elif self.stdout.tell() + len(data) > _MAX_STDOUT_BYTES:
            self.error = CatalogResultError(
                f"Catalog result exceeds {_MAX_STDOUT_BYTES} bytes. Try a smaller search page."
            )
            self.ready.set()
        else:
            self.stdout.write(data)

    def pipe_connection_lost(self, fd, exc):
        if exc is not None and self.error is None:
            self.error = exc
            self.ready.set()

    def connection_lost(self, exc):
        # The subprocess transport finishes only after exit and both pipe closures.
        if self.error is None:
            self.error = exc
        self.closed.set()
        self.ready.set()


async def _collect_catalog(command, timeout, deadline):
    loop = asyncio.get_running_loop()
    # OS process creation cannot be interrupted. Charge it to the same deadline
    # and take ownership of the transport before checking the remaining budget.
    transport, result = await loop.subprocess_exec(
        _CatalogProtocol, *command, stdin=None, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        remaining = deadline - time.monotonic()
        if remaining > 0:
            with suppress(asyncio.TimeoutError):
                await asyncio.wait_for(result.ready.wait(), remaining)
        if not result.ready.is_set() or time.monotonic() > deadline:
            raise subprocess.TimeoutExpired(
                command, timeout, output=result.stdout.getvalue() or None,
                stderr=result.stderr.getvalue() or None,
            )
        if result.error is not None:
            raise result.error
        status = transport.get_returncode()
        if status:
            raise subprocess.CalledProcessError(
                status, command, result.stdout.getvalue(), result.stderr.getvalue()
            )
        return result.stdout.getvalue()
    finally:
        # Close our pipe ends even if descendants still have the writers.
        # close() also kills a running direct child. Bound the wait for its
        # exit notification and preserve the original failure on cleanup errors.
        with suppress(OSError):
            transport.close()
        if not result.closed.is_set():
            with suppress(asyncio.TimeoutError):
                await asyncio.wait_for(result.closed.wait(), _CLEANUP_SECONDS)


def _run_catalog(command):
    timeout = _TIMEOUT_SECONDS
    deadline = time.monotonic() + timeout

    def drive():
        # Keep the caller's configured loop intact. Windows needs a proactor
        # for cancellable pipe reads, even with a custom selector policy.
        loop = asyncio.ProactorEventLoop() if sys.platform == "win32" else asyncio.new_event_loop()
        try:
            return loop.run_until_complete(_collect_catalog(command, timeout, deadline))
        finally:
            loop.close()

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        pass
    else:
        # A synchronous call cannot nest event loops in the same thread.
        with ThreadPoolExecutor(max_workers=1) as worker:
            return worker.submit(drive).result()
    return drive()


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
