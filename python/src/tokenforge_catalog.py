"""Read-only Python bindings for the TokenForge published catalog CLI."""

from contextlib import suppress
import io
from itertools import islice
import json
import os
import re
import selectors
import subprocess
import time


_MAX_STDOUT_BYTES = 128 * 1024 * 1024
_MAX_STDERR_BYTES = 64 * 1024
_TIMEOUT_SECONDS = 30
_CLEANUP_SECONDS = 0.25
_MAX_BATCH_IDS = 25
_APP_ID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


class CatalogResultError(ValueError):
    """The native executable returned an invalid or unsupported result."""


if os.name == "nt":
    # Windows selectors only accept sockets. Peek before reading a synchronous
    # anonymous pipe so an inherited writer cannot strand a blocking read.
    import ctypes
    from ctypes import wintypes
    import msvcrt

    _peek_pipe = ctypes.WinDLL("kernel32", use_last_error=True).PeekNamedPipe
    _peek_pipe.argtypes = (
        wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
        wintypes.LPDWORD, wintypes.LPDWORD, wintypes.LPDWORD,
    )
    _peek_pipe.restype = wintypes.BOOL

    def _drain_pipes(pipes, remaining, consume):
        active = {pipe: msvcrt.get_osfhandle(pipe.fileno()) for pipe in pipes}
        available = wintypes.DWORD()
        while active:
            remaining()
            progress = False
            for pipe, handle in list(active.items()):
                if not _peek_pipe(handle, None, 0, None, ctypes.byref(available), None):
                    error = ctypes.get_last_error()
                    if error != 109:  # ERROR_BROKEN_PIPE means all writers closed.
                        raise ctypes.WinError(error)
                    del active[pipe]
                elif available.value:
                    consume(pipe, pipe.read(min(32768, available.value)))
                    progress = True
            if active and not progress:
                time.sleep(min(0.01, remaining()))

else:
    def _drain_pipes(pipes, remaining, consume):
        # Watch the two pipes directly. Reaping via Popen does not rely on
        # asyncio child watchers or a running event loop in the caller.
        with selectors.DefaultSelector() as selector:
            for pipe in pipes:
                selector.register(pipe, selectors.EVENT_READ)
            while selector.get_map():
                for key, _ in selector.select(remaining()):
                    pipe = key.fileobj
                    data = pipe.read(32768)
                    if data:
                        consume(pipe, data)
                    else:
                        selector.unregister(pipe)


def _run_catalog(command):
    stdout = io.BytesIO()
    stderr = io.BytesIO()
    timeout = _TIMEOUT_SECONDS
    deadline = time.monotonic() + timeout

    def remaining():
        budget = deadline - time.monotonic()
        if budget <= 0:
            raise subprocess.TimeoutExpired(command, timeout)
        return budget

    def consume(pipe, data):
        if pipe is process.stderr:
            stderr.write(data[:_MAX_STDERR_BYTES - stderr.tell()])
        elif stdout.tell() + len(data) > _MAX_STDOUT_BYTES:
            raise CatalogResultError(
                f"Catalog result exceeds {_MAX_STDOUT_BYTES} bytes. Try a smaller search page."
            )
        else:
            stdout.write(data)

    # OS launch cannot be interrupted by the deadline. Use unbuffered reads
    # so each readiness notification requires at most one system read.
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    try:
        _drain_pipes((process.stdout, process.stderr), remaining, consume)
        status = process.wait(timeout=remaining())
        remaining()
    except subprocess.TimeoutExpired:
        raise subprocess.TimeoutExpired(
            command, timeout, output=stdout.getvalue() or None, stderr=stderr.getvalue() or None
        ) from None
    finally:
        # Also runs on KeyboardInterrupt. Never wait for descendants to close
        # their writers or let a cleanup failure replace the original error.
        for pipe in (process.stdout, process.stderr):
            with suppress(OSError):
                pipe.close()
        if process.returncode is None:
            with suppress(OSError):
                process.kill()
            with suppress(OSError, subprocess.TimeoutExpired):
                process.wait(timeout=_CLEANUP_SECONDS)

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

    def get_application(self, app_id, *, include_non_verified=False, evidence_summary=False):
        """Return the CLI's v1 result for an exact application ID."""
        options = ["--id", app_id]
        if evidence_summary:
            options.append("--evidence-summary")
        return self._query("get", options, include_non_verified, evidence_summary=evidence_summary)

    def get_applications(self, app_ids, *, include_non_verified=False):
        """Return up to 25 exact lookups in one call, preserving order, duplicates and misses."""
        if isinstance(app_ids, (str, bytes)):
            raise TypeError("Pass app_ids as an iterable of AppId strings")
        ids = list(islice(app_ids, _MAX_BATCH_IDS + 1))
        if not 1 <= len(ids) <= _MAX_BATCH_IDS:
            raise ValueError(f"Pass from 1 to {_MAX_BATCH_IDS} AppIds")
        if any(not isinstance(value, str) or not _APP_ID.fullmatch(value) for value in ids):
            raise ValueError("Each AppId must be a hyphenated GUID")
        batch = self._read_result("get-many", [item for value in ids for item in ("--id", value)], include_non_verified)
        self._validate_version(batch)
        rows = batch.get("Results")
        if batch.get("CatalogRevision") != self._revision or not isinstance(rows, list) or len(rows) != len(ids):
            raise CatalogResultError("Invalid catalog batch envelope")
        for expected, row in zip(ids, rows):
            expected = expected.lower()
            if not isinstance(row, dict) or row.get("AppId") != expected:
                raise CatalogResultError("Catalog batch result does not match the requested AppId")
            detail = row.get("Result")
            self._validate_result(detail, None, "full", False)
            if detail["Count"] > 1 or any(app.get("AppId") != expected for app in detail["Applications"]):
                raise CatalogResultError("Catalog batch lookup returned an unexpected application")
        return batch

    def _read_result(self, operation, options, include_non_verified):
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
        return result

    @staticmethod
    def _validate_version(result):
        if not isinstance(result, dict):
            raise CatalogResultError("Expected a catalog result object")
        version = result.get("SchemaVersion")
        if type(version) is not int or version != 1:
            raise CatalogResultError("Unsupported catalog result schema version")
    def _query(self, operation, options, include_non_verified, page=None, projection="full", evidence_summary=False):
        result = self._read_result(operation, options, include_non_verified)
        self._validate_result(result, page, projection, evidence_summary)
        return result

    def _validate_result(self, result, page, projection, evidence_summary):
        self._validate_version(result)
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
        if evidence_summary:
            trust = "manifestVerified" if self._trusted_manifest is not None else "callerLabelled"
            if result.get("EvidenceSummary") != {
                    "SnapshotTrust": trust, "LookupStatus": "matched" if count else "noMatchInSelectedPartition",
                    "TokenScopeStatus": "scopeEvidenceNotRequested", "TenantConsentStatus": "scopeEvidenceNotRequested"}:
                raise CatalogResultError("Invalid catalog evidence summary")
