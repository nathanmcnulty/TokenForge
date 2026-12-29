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

    code = "OperationFailed"


class CatalogProcessError(subprocess.CalledProcessError):
    """Keep subprocess diagnostics available without printing paths or arguments."""

    code = "OperationFailed"
    reason = None

    def __str__(self):
        return f"Native published catalog query returned non-zero exit status {self.returncode}."

    __repr__ = __str__


class CatalogTimeoutError(subprocess.TimeoutExpired):
    """The native catalog query exceeded its deadline."""

    code = "OperationFailed"

    def __str__(self):
        return f"Native published catalog query timed out after {self.timeout} seconds."

    __repr__ = __str__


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
        raise CatalogTimeoutError(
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
        raise CatalogProcessError(status, command, stdout.getvalue(), stderr.getvalue())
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


def _check_reason(error):
    """Expose only recognized reasons from a complete, bounded v1 check failure."""
    if error.returncode != 1 or error.stdout or not error.stderr or len(error.stderr) > 4096:
        return None
    try:
        data = json.loads(error.stderr.decode("utf-8"), object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        return None
    if (isinstance(data, dict) and len(data) == 5 and type(data.get("SchemaVersion")) is int
            and data["SchemaVersion"] == 1 and data.get("Succeeded") is False
            and data.get("Code") == "OperationFailed" and isinstance(data.get("Message"), str)
            and data.get("Reason") in ("MissingCatalogInput", "InvalidCatalogInput")):
        return data["Reason"]
    return None


def _absolute_path(value):
    path = os.fspath(value)
    if not os.fsdecode(path).strip():
        raise ValueError("Supply a non-blank catalog path")
    return os.path.abspath(path)


class PublishedCatalog:
    """Query a local snapshot using a trusted executable and optional independently trusted manifest."""

    def __init__(self, snapshot, revision, *, executable, trusted_manifest=None):
        if not re.fullmatch(r"[0-9a-fA-F]{40}", revision):
            raise ValueError("Use the full 40-character catalog revision")
        self._revision = revision.lower()
        self._snapshot = _absolute_path(snapshot)
        self._executable = _absolute_path(executable)
        self._trusted_manifest = (
            _absolute_path(trusted_manifest) if trusted_manifest is not None else None
        )

    def _scope_options(self, public_scope_export, private_scope_audit):
        if self._trusted_manifest is None or (public_scope_export is None) == (private_scope_audit is None):
            raise ValueError("Supply a trusted manifest and exactly one scope evidence input")
        if private_scope_audit is not None:
            return ["--private-scope-audit", _absolute_path(private_scope_audit)]
        return ["--public-scope-export", _absolute_path(public_scope_export)]

    def check(self, *, public_scope_export=None, private_scope_audit=None):
        """Validate the snapshot and optional pinned scope evidence, returning the native v1 summary."""
        scope_expected = public_scope_export is not None or private_scope_audit is not None
        options = self._scope_options(public_scope_export, private_scope_audit) if scope_expected else []
        try:
            result = self._read_result("check", options, False)
        except CatalogProcessError as error:
            error.reason = _check_reason(error)
            raise
        self._validate_version(result)
        if (len(result) != 7 or result.get("Succeeded") is not True
                or result.get("CatalogRevision") != self._revision
                or result.get("ManifestValidated") is not (self._trusted_manifest is not None)
                or result.get("ScopeEvidenceLoaded") is not scope_expected):
            raise CatalogResultError("Invalid catalog check summary")
        for field in ("VerifiedApplicationCount", "NonVerifiedApplicationCount"):
            count = result.get(field)
            if type(count) is not int or not 0 <= count <= 2**31 - 1:
                raise CatalogResultError("Invalid catalog check count")
        return result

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
        result = self._read_result("search", options, include_non_verified)
        expected_id = os.fsdecode(app_id).strip().lower() if app_id is not None else None
        self._validate_result(result, page, projection, False, expected_id=expected_id)
        return result

    def get_application(self, app_id, *, include_non_verified=False, evidence_summary=False):
        """Return the CLI's v1 result for an exact application ID."""
        options = ["--id", app_id]
        if evidence_summary:
            options.append("--evidence-summary")
        result = self._read_result("get", options, include_non_verified)
        self._validate_result(result, None, "full", evidence_summary, expected_id=app_id.strip().lower())
        return result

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
            self._validate_result(detail, None, "full", False, expected_id=expected)
        return batch

    def get_scope_evidence_batch(self, pairs, *, public_scope_export=None, private_scope_audit=None,
                                 include_non_verified=False, evidence_summary=False):
        """Return pinned scope evidence for 1–25 exact (AppId, ResourceId) pairs."""
        options = self._scope_options(public_scope_export, private_scope_audit)
        if isinstance(pairs, (str, bytes)):
            raise TypeError("Pass pairs as an iterable of (AppId, ResourceId) tuples")
        pairs = list(islice(pairs, _MAX_BATCH_IDS + 1))
        if not 1 <= len(pairs) <= _MAX_BATCH_IDS:
            raise ValueError(f"Pass from 1 to {_MAX_BATCH_IDS} application/resource pairs")
        ids = []
        for pair in pairs:
            if (not isinstance(pair, (tuple, list)) or len(pair) != 2 or
                    any(not isinstance(value, str) or not _APP_ID.fullmatch(value) or
                        not any(char not in "0-" for char in value) for value in pair)):
                raise ValueError("Each pair must contain two non-empty hyphenated GUIDs")
            ids.append((pair[0].lower(), pair[1].lower()))
        private = private_scope_audit is not None
        if evidence_summary:
            options.append("--evidence-summary")
        for app, resource in ids:
            options.extend(("--pair", f"{app}/{resource}"))
        batch = self._read_result("get-scope-many", options, include_non_verified)
        self._validate_version(batch)
        rows = batch.get("Results")
        if batch.get("CatalogRevision") != self._revision or not isinstance(rows, list) or len(rows) != len(ids):
            raise CatalogResultError("Invalid scope evidence batch envelope")
        for pair, row in zip(ids, rows):
            self._validate_scope_pair(row, pair)
            detail = row.get("Result")
            self._validate_version(detail, 2 if private else 1)
            self._validate_scope_pair(detail, pair)
            observations = detail.get("AnonymousObservations")
            audit, export = detail.get("Audit"), detail.get("PublicScopeExportSha256")
            if (detail.get("CatalogRevision") != self._revision or not isinstance(observations, list)
                    or (private and (not isinstance(audit, dict) or "PublicScopeExportSha256" not in detail or export is not None))
                    or (not private and ("Audit" in detail or not isinstance(export, str)
                                         or not re.fullmatch(r"[0-9a-f]{64}", export)))):
                raise CatalogResultError("Invalid scope evidence result")
            for observation in observations:
                self._validate_scope_pair(observation, pair, keys=("ClientId", "ResourceId"))
            claims = detail.get("PublishedClaims")
            self._validate_result(claims, None, "full", False, expected_id=pair[0])
            if private:
                self._validate_audit(audit, pair, len(observations))
            if evidence_summary or "EvidenceSummary" in detail:
                self._validate_scope_summary(detail.get("EvidenceSummary"), claims["Count"], observations, audit)
        return batch

    @staticmethod
    def _validate_scope_summary(summary, count, observations, audit):
        if audit is None:
            token, consent = "noMatchInSuppliedExport", "consentEvidenceNotSupplied"
        elif audit["TokenScopeObservations"] is None:
            token = consent = "outsideSuppliedAudit"
        else:
            token = "noMatchInSuppliedAudit"
            consent = ("observed" if audit["TenantConsentEvidence"]["status"] == "observed"
                       else "noMatchInSuppliedAudit")
        matched = count or observations or consent == "observed"
        if summary != {
                "SnapshotTrust": "manifestVerified",
                "LookupStatus": "matched" if matched else "noMatchInSuppliedEvidence",
                "TokenScopeStatus": "observed" if observations else token,
                "TenantConsentStatus": consent}:
            raise CatalogResultError("Invalid scope evidence summary")

    @classmethod
    def _validate_audit(cls, audit, pair, observation_count):
        if (audit.keys() != {"Sha256", "Metadata", "CatalogVerification", "PublishedPermissionClaims",
                             "TenantConsentEvidence", "TokenScopeObservations", "ScopeSourceSha256"}
                or not isinstance(audit["Sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", audit["Sha256"])
                or not isinstance(audit["ScopeSourceSha256"], dict)):
            raise CatalogResultError("Invalid private scope audit")
        metadata, verification = audit["Metadata"], audit["CatalogVerification"]
        if not ((metadata is None and verification is None)
                or (isinstance(metadata, dict) and isinstance(verification, dict))):
            raise CatalogResultError("Invalid private audit client")

        claims, consent = audit["PublishedPermissionClaims"], audit["TenantConsentEvidence"]
        tokens, hashes = audit["TokenScopeObservations"], audit["ScopeSourceSha256"]
        # A client can be known even when the requested pair is outside the audit.
        if tokens is None:
            if claims is not None or consent is not None or observation_count or hashes:
                raise CatalogResultError("Invalid private audit miss")
            return
        if (metadata is None or not isinstance(claims, list) or not isinstance(tokens, list)
                or len(tokens) != observation_count or not isinstance(consent, dict)
                or not isinstance(consent.get("observations"), list)
                or consent.get("status") != ("observed" if consent["observations"] else "unknown")
                or not (tokens or consent["observations"])):
            raise CatalogResultError("Invalid private audit pair")
        paths = set()
        for row in tokens:
            cls._validate_scope_pair(row, pair, keys=("ClientId", "ResourceId"))
            path = row.get("SourcePath")
            if (len(row) != 7 or not isinstance(path, str) or not path
                    or row.get("Evidence") != "AnonymousTenantTokenObservation"
                    or not isinstance(row.get("SignatureValidated"), bool)
                    or not isinstance(row.get("ObservedAt"), str)
                    or not isinstance(row.get("Scopes"), list)
                    or any(not isinstance(scope, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,256}", scope)
                           for scope in row["Scopes"])):
                raise CatalogResultError("Invalid private audit observation")
            paths.add(path)
        if paths != hashes.keys() or any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value)
                                         for value in hashes.values()):
            raise CatalogResultError("Invalid private audit source hashes")

    @staticmethod
    def _validate_scope_pair(row, pair, *, keys=("AppId", "ResourceId")):
        if not isinstance(row, dict) or (row.get(keys[0]), row.get(keys[1])) != pair:
            raise CatalogResultError("Scope evidence does not match the requested application/resource pair")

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
    def _validate_version(result, expected=1):
        if not isinstance(result, dict):
            raise CatalogResultError("Expected a catalog result object")
        version = result.get("SchemaVersion")
        if type(version) is not int or version != expected:
            raise CatalogResultError("Unsupported catalog result schema version")

    def _validate_result(self, result, page, projection, evidence_summary, *, expected_id=None):
        self._validate_version(result)
        count = result.get("Count")
        applications = result.get("Applications")
        if (result.get("CatalogRevision") != self._revision
                or type(count) is not int
                or count < 0
                or not isinstance(applications, list)
                or any(not isinstance(row, dict) for row in applications)):
            raise CatalogResultError("Invalid catalog result envelope")
        if expected_id is not None and (count > 1 or any(row.get("AppId") != expected_id for row in applications)):
            raise CatalogResultError("Catalog lookup returned an unexpected application")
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
