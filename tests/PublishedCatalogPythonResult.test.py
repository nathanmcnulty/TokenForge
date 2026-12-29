"""Check catalog parsing and subprocess handling with synthetic local data."""

import asyncio
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python" / "src"))

from tokenforge_catalog import CatalogProcessError, CatalogResultError, PublishedCatalog


REVISION = "a" * 40


class CatalogResultTests(unittest.TestCase):
    def setUp(self):
        self.catalog = PublishedCatalog("snapshot", REVISION, executable="tokenforge")
        self.envelope = {
            "SchemaVersion": 1,
            "CatalogRevision": REVISION,
            "Count": 1,
            "Applications": [{"DisplayName": "Café 東京", "Scores": [0, -1.25], "MatchingEvidence": []}],
        }

    def test_check_reason_is_bounded_and_allowlisted(self):
        failure = dict(SchemaVersion=1, Code="OperationFailed", Succeeded=False,
                       Message="private", Reason="MissingCatalogInput")
        raw = json.dumps(failure).encode()
        for stderr, expected in (
            (raw, "MissingCatalogInput"),
            (raw.ljust(4096), "MissingCatalogInput"),
            (raw.replace(b"Missing", b"Invalid"), "InvalidCatalogInput"),
            (raw.replace(b"Missing", b"private"), None),
            (raw.replace(b"false", b"0"), None),
            (b'{"Reason":"InvalidCatalogInput",' + raw[1:], None),
            (raw.ljust(4097), None), (b"private", None),
        ):
            error = CatalogProcessError(1, ["private"], b"", stderr)
            with self.subTest(expected=expected), patch("tokenforge_catalog._run_catalog", side_effect=error):
                with self.assertRaises(CatalogProcessError) as caught:
                    self.catalog.check()
                self.assertEqual(caught.exception.reason, expected)
                self.assertNotIn("private", str(caught.exception))

    def query(self, stdout, **options):
        with patch("tokenforge_catalog._run_catalog", return_value=stdout):
            return self.catalog.search(**options)

    def test_check_summary(self):
        summary = dict(SchemaVersion=1, Succeeded=True, CatalogRevision=REVISION, ManifestValidated=False,
                       VerifiedApplicationCount=3, NonVerifiedApplicationCount=0, ScopeEvidenceLoaded=False)
        with patch("tokenforge_catalog._run_catalog", return_value=json.dumps(summary).encode()):
            self.assertEqual(self.catalog.check(), summary)
        for field, value in (("SchemaVersion", True), ("Succeeded", 1), ("Succeeded", False),
                             ("CatalogRevision", "b" * 40), ("ManifestValidated", True),
                             ("ScopeEvidenceLoaded", 0), ("ScopeEvidenceLoaded", True),
                             ("VerifiedApplicationCount", -1), ("NonVerifiedApplicationCount", True),
                             ("VerifiedApplicationCount", 2**31), ("NonVerifiedApplicationCount", 0.0),
                             ("Applications", [])):
            invalid = {**summary, field: value}
            with self.subTest(field=field, value=value), patch(
                    "tokenforge_catalog._run_catalog", return_value=json.dumps(invalid).encode()):
                with self.assertRaises(CatalogResultError):
                    self.catalog.check()

    def test_check_scope_arguments(self):
        pinned = PublishedCatalog("snapshot", REVISION.upper(), executable="tokenforge", trusted_manifest="pins")
        summary = dict(SchemaVersion=1, Succeeded=True, CatalogRevision=REVISION, ManifestValidated=True,
                       VerifiedApplicationCount=0, NonVerifiedApplicationCount=1, ScopeEvidenceLoaded=True)
        with patch("tokenforge_catalog._run_catalog", return_value=json.dumps(summary).encode()) as run:
            with self.assertRaises(ValueError):
                self.catalog.check(public_scope_export="export")
            with self.assertRaises(ValueError):
                pinned.check(public_scope_export="export", private_scope_audit="audit")
            run.assert_not_called()
            for field in ("public_scope_export", "private_scope_audit"):
                self.assertEqual(pinned.check(**{field: "evidence file"}), summary)
                run.assert_called_with([
                    os.path.abspath("tokenforge"), "catalog", "check", "--snapshot", os.path.abspath("snapshot"),
                    "--revision", REVISION, "--" + field.replace("_", "-"), os.path.abspath("evidence file"),
                    "--trusted-manifest", os.path.abspath("pins"),
                ])
            with self.assertRaises(CatalogResultError):
                pinned.check()

    def test_blank_paths_never_launch_native(self):
        paths = dict(snapshot="snapshot", revision=REVISION, executable="tokenforge", trusted_manifest="pins")
        pinned = PublishedCatalog(**paths)
        pair = ("abcdef00-0000-0000-0000-000000000001", "abcdef00-0000-0000-0000-000000000002")
        with patch("tokenforge_catalog._run_catalog") as run:
            for blank in ("", " \t\n", b" ", os.fsencode("\u2003"), Path("   ")):
                for field in ("snapshot", "executable", "trusted_manifest"):
                    with self.subTest(field=field, blank=blank), self.assertRaisesRegex(ValueError, "non-blank"):
                        PublishedCatalog(**{**paths, field: blank})
                for field in ("public_scope_export", "private_scope_audit"):
                    with self.subTest(field=field, blank=blank):
                        with self.assertRaisesRegex(ValueError, "non-blank"):
                            pinned.check(**{field: blank})
                        with self.assertRaisesRegex(ValueError, "non-blank"):
                            pinned.get_scope_evidence_batch([pair], **{field: blank})
            run.assert_not_called()

    @unittest.skipUnless(os.environ.get("TOKENFORGE_TEST_NATIVE"), "requires local native executable")
    def test_check_native(self):
        executable = os.environ["TOKENFORGE_TEST_NATIVE"]
        examples = Path(__file__).resolve().parents[1] / "docs/examples"
        snapshot = examples / "catalog"
        trusted = examples / "catalog-trusted.json"
        pins = json.loads(trusted.read_bytes())
        revision = pins["CatalogRevision"]
        expected = dict(SchemaVersion=1, Succeeded=True, CatalogRevision=revision, ManifestValidated=False,
                        VerifiedApplicationCount=3, NonVerifiedApplicationCount=0, ScopeEvidenceLoaded=False)
        self.assertEqual(PublishedCatalog(snapshot, revision, executable=executable).check(), expected)
        expected["ManifestValidated"] = True
        pinned = PublishedCatalog(snapshot, revision, executable=executable, trusted_manifest=trusted)
        self.assertEqual(pinned.check(), expected)
        export = Path(__file__).parent / "fixtures/publication/public-canary/scopes.json"
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "public pins.json"
            manifest.write_text(json.dumps(dict(pins, SchemaVersion=2,
                                               PublicScopeExportSha256=hashlib.sha256(export.read_bytes()).hexdigest())))
            catalog = PublishedCatalog(snapshot, revision, executable=executable, trusted_manifest=manifest)
            self.assertEqual(catalog.check(public_scope_export=export), dict(expected, ScopeEvidenceLoaded=True))
            with self.assertRaises(subprocess.CalledProcessError):
                catalog.check(public_scope_export=trusted)

    def test_pages_require_consistent_metadata(self):
        page = dict(self.envelope, Count=3, PageSize=1, Offset=1, NextOffset=2)
        self.assertEqual(self.query(json.dumps(page).encode(), page_size=1, offset=1), page)
        for change in (dict(Count=1), dict(Offset=True), dict(PageSize=True),
                       dict(NextOffset=3), dict(Applications=[])):
            with self.subTest(change=change), self.assertRaisesRegex(CatalogResultError, "Invalid catalog page"):
                self.query(json.dumps(dict(page, **change)).encode(), page_size=1, offset=1)
        empty = dict(page, PageSize=25, Offset=9, NextOffset=None, Applications=[])
        self.assertEqual(self.query(json.dumps(empty).encode(), offset=9), empty)

    def test_valid_result_preserves_unicode_and_numbers(self):
        stdout = json.dumps(self.envelope, ensure_ascii=False).encode("utf-8")
        self.assertEqual(self.query(stdout), self.envelope)

    def test_exact_lookup_checks_identity_and_cardinality(self):
        app = "abcdef00-0000-0000-0000-000000000001"
        hit = dict(AppId=app, MatchingEvidence=[])
        for rows in ([], [hit], [hit, hit], [dict(hit, AppId=app[:-1] + "2")], [{"MatchingEvidence": []}]):
            result = dict(self.envelope, Count=len(rows), Applications=rows)
            with self.subTest(rows=rows), patch("tokenforge_catalog._run_catalog", return_value=json.dumps(result).encode()):
                if rows in ([], [hit]):
                    self.assertEqual(self.catalog.get_application(app.upper()), result)
                else:
                    with self.assertRaises(CatalogResultError):
                        self.catalog.get_application(app)

    def test_id_search_checks_total_and_identity_even_on_one_row_pages(self):
        app = "abcdef00-0000-0000-0000-000000000001"
        options = dict(app_id=f" {app.upper()} ", projection="compact", page_size=1)
        hit = dict(AppId=app, MatchedNames=[])
        page = dict(self.envelope, Applications=[hit], PageSize=1, Offset=0, NextOffset=None)
        self.assertEqual(self.query(json.dumps(page).encode(), **options), page)
        for change in (
            dict(Applications=[dict(hit, AppId=app[:-1] + "2")]),
            dict(Applications=[dict(hit, AppId=[app])]),
            dict(Applications=[dict(MatchedNames=[])]),
            dict(Count=2, NextOffset=1),
            dict(Count=2, Offset=2, Applications=[]),
        ):
            invalid = dict(page, **change)
            with self.subTest(change=change), self.assertRaises(CatalogResultError) as caught:
                self.query(json.dumps(invalid).encode(), offset=invalid["Offset"], **options)
            self.assertEqual(caught.exception.code, "OperationFailed")
        full = dict(AppId=app, MatchingEvidence=[])
        with self.assertRaises(CatalogResultError):
            self.query(json.dumps(dict(self.envelope, Count=2, Applications=[full, full])).encode(), app_id=app)

    def test_scope_summaries_and_private_audit(self):
        app = "abcdef00-0000-0000-0000-000000000001"
        resource = "abcdef00-0000-0000-0000-000000000002"
        catalog = PublishedCatalog("snapshot", REVISION, executable="tokenforge", trusted_manifest="manifest.json")
        pair = dict(AppId=app, ResourceId=resource)
        detail = dict(pair, SchemaVersion=1, CatalogRevision=REVISION, PublicScopeExportSha256="1" * 64,
                      PublishedClaims=dict(self.envelope, Count=0, Applications=[]), AnonymousObservations=[])

        def check(result, valid=True, summary=True):
            batch = dict(SchemaVersion=1, CatalogRevision=REVISION, Results=[dict(pair, Result=result)])
            options = ({"private_scope_audit": "audit.json"} if result["SchemaVersion"] == 2
                       else {"public_scope_export": "scopes.json"})
            with self.subTest(result=result), patch("tokenforge_catalog._run_catalog", return_value=json.dumps(batch).encode()):
                def query():
                    return catalog.get_scope_evidence_batch([(app, resource)], evidence_summary=summary, **options)
                if valid:
                    self.assertEqual(query(), batch)
                else:
                    with self.assertRaises(CatalogResultError):
                        query()

        miss = dict(SnapshotTrust="manifestVerified", LookupStatus="noMatchInSuppliedEvidence",
                    TokenScopeStatus="noMatchInSuppliedExport", TenantConsentStatus="consentEvidenceNotSupplied")
        check(dict(detail, EvidenceSummary=miss))
        for key in miss:
            check(dict(detail, EvidenceSummary=dict(miss, **{key: "observed"})), False)
        check(dict(detail, EvidenceSummary={"SnapshotTrust": "manifestVerified"}), False)
        claims = dict(self.envelope, Applications=[dict(AppId=app, MatchingEvidence=[])])
        check(dict(detail, PublishedClaims=claims, EvidenceSummary=dict(miss, LookupStatus="matched")))

        audit = dict(Sha256="a" * 64, Metadata=None, CatalogVerification=None, PublishedPermissionClaims=None,
                     TenantConsentEvidence=None, TokenScopeObservations=None, ScopeSourceSha256={})
        outside = dict(miss, TokenScopeStatus="outsideSuppliedAudit", TenantConsentStatus="outsideSuppliedAudit")
        private = dict(detail, SchemaVersion=2, PublicScopeExportSha256=None, Audit=audit)
        check(dict(private, EvidenceSummary=outside))
        check(dict(private, EvidenceSummary=miss), False)
        check(dict(private, Audit={}), False, summary=False)
        client = dict(audit, Metadata={}, CatalogVerification={})
        check(dict(private, Audit=client, EvidenceSummary=outside))

        event = dict(Activity="Consent to application", ObservedAt="2026-01-01T00:00:00.0000000Z",
                     ScopesBefore=None, ScopesAfter=["Read"], AddedScopes=None, RemovedScopes=None,
                     source=dict(kind="operatorReviewedTenantGrantAudit", sha256="7" * 64))
        grant = dict(client, PublishedPermissionClaims=[], TokenScopeObservations=[],
                     TenantConsentEvidence={"status": "observed", "observations": [event]})
        summary = dict(miss, LookupStatus="matched", TokenScopeStatus="noMatchInSuppliedAudit",
                       TenantConsentStatus="observed")
        check(dict(private, Audit=grant, EvidenceSummary=summary))
        check(dict(private, Audit=grant, EvidenceSummary=dict(summary, LookupStatus=miss["LookupStatus"])), False)

        observation = dict(ClientId=app, ResourceId=resource, ObservedAt="2026-01-01T00:00:00Z",
                           Scopes=["Read"], Evidence="AnonymousTenantTokenObservation", SignatureValidated=False)
        token = dict(grant, TokenScopeObservations=[dict(observation, SourcePath="source")],
                     ScopeSourceSha256={"source": "B" * 64}, TenantConsentEvidence={"status": "unknown", "observations": []})
        observed = dict(private, AnonymousObservations=[observation], Audit=token,
                        EvidenceSummary=dict(summary, TokenScopeStatus="observed", TenantConsentStatus="noMatchInSuppliedAudit"))
        check(observed)
        for change in (dict(Sha256="bad"), dict(Metadata=[]), dict(CatalogVerification=None),
                       dict(PublishedPermissionClaims={}), dict(TokenScopeObservations=[None]),
                       dict(TokenScopeObservations=[dict(observation, SourcePath="source", Scopes=[None])]),
                       dict(TenantConsentEvidence={"status": "observed", "observations": []}),
                       dict(ScopeSourceSha256={"source": "bad"}), dict(ScopeSourceSha256=[])):
            check(dict(observed, Audit=dict(token, **change)), False)

    def test_scope_batch_rejects_misbound_nested_results(self):
        app = "abcdef00-0000-0000-0000-000000000001"
        resource = "abcdef00-0000-0000-0000-000000000002"
        other = "abcdef00-0000-0000-0000-000000000003"
        catalog = PublishedCatalog("snapshot", REVISION, executable="tokenforge", trusted_manifest="manifest.json")
        pairs = [(app.upper(), resource), (app, resource)]
        detail = {"SchemaVersion": 1, "CatalogRevision": REVISION, "AppId": app, "ResourceId": resource,
                  "PublishedClaims": dict(self.envelope, Count=0, Applications=[]),
                  "PublicScopeExportSha256": "1" * 64,
                  "AnonymousObservations": [{"ClientId": app, "ResourceId": resource}]}
        row = {"AppId": app, "ResourceId": resource, "Result": detail}
        batch = {"SchemaVersion": 1, "CatalogRevision": REVISION, "Results": [row, row]}
        with patch("tokenforge_catalog._run_catalog", return_value=json.dumps(batch).encode()) as run:
            self.assertEqual(catalog.get_scope_evidence_batch(pairs, public_scope_export="scopes.json"), batch)
            args = run.call_args.args[0]
            self.assertEqual(args[2], "get-scope-many")
            self.assertEqual(args.count(f"{app}/{resource}"), 2)
            self.assertIn("--trusted-manifest", args)
        for mismatch in (dict(detail, ResourceId=other),
                         dict(detail, AnonymousObservations=[{"ClientId": app, "ResourceId": other}]),
                         dict(detail, Audit={})):
            broken = dict(batch, Results=[row, dict(row, Result=mismatch)])
            with self.subTest(mismatch=mismatch), patch("tokenforge_catalog._run_catalog", return_value=json.dumps(broken).encode()):
                with self.assertRaises(CatalogResultError):
                    catalog.get_scope_evidence_batch(pairs, public_scope_export="scopes.json")
        with patch("tokenforge_catalog._run_catalog") as run:
            zero = "00000000-0000-0000-0000-000000000000"
            for pair in ((zero, resource), (app, zero)):
                with self.assertRaises(ValueError):
                    catalog.get_scope_evidence_batch([pair], public_scope_export="scopes.json")
            for options in ({}, {"public_scope_export": "a", "private_scope_audit": "b"}):
                with self.assertRaises(ValueError):
                    catalog.get_scope_evidence_batch(pairs, **options)
            with self.assertRaises(ValueError):
                self.catalog.get_scope_evidence_batch(pairs, public_scope_export="scopes.json")
            run.assert_not_called()

    def test_batch_preserves_order_and_validates_nested_results(self):
        one = "abcdef00-0000-0000-0000-000000000001"
        missing = "abcdef00-0000-0000-0000-000000000002"
        requested = (one.upper(), missing, one)
        hit = dict(self.envelope, Applications=[{"AppId": one, "MatchingEvidence": []}])
        miss = dict(self.envelope, Count=0, Applications=[])
        batch = {"SchemaVersion": 1, "CatalogRevision": REVISION,
                 "Results": [{"AppId": one, "Result": hit}, {"AppId": missing, "Result": miss},
                             {"AppId": one, "Result": hit}]}
        with patch("tokenforge_catalog._run_catalog", return_value=json.dumps(batch).encode()) as run:
            self.assertEqual(self.catalog.get_applications(iter(requested), include_non_verified=True), batch)
            options = run.call_args.args[0]
            self.assertEqual(options[2], "get-many")
            self.assertEqual([options[i + 1] for i, value in enumerate(options) if value == "--id"], list(requested))
            self.assertIn("--include-non-verified", options)
        for broken in (
            dict(batch, Results=[]),
            dict(batch, Results=batch["Results"][::-1][1:]),
            dict(batch, Results=[*batch["Results"][:2], {"AppId": missing, "Result": hit}]),
            dict(batch, Results=[*batch["Results"][:2], {"AppId": one, "Result": dict(hit, CatalogRevision="b" * 40)}]),
            dict(batch, Results=[*batch["Results"][:2], {"AppId": one, "Result": dict(hit, SchemaVersion=True)}]),
            dict(batch, Results=[*batch["Results"][:2], {"AppId": one,
                 "Result": dict(hit, Applications=[{"AppId": missing, "MatchingEvidence": []}])}]),
        ):
            with self.subTest(broken=broken), patch("tokenforge_catalog._run_catalog", return_value=json.dumps(broken).encode()):
                with self.assertRaises(CatalogResultError):
                    self.catalog.get_applications(requested)
        with patch("tokenforge_catalog._run_catalog") as run:
            for invalid in ([], ["invalid"], [one] * 26):
                with self.assertRaises(ValueError):
                    self.catalog.get_applications(invalid)
            with self.assertRaises(TypeError):
                self.catalog.get_applications(one)
            run.assert_not_called()

    def test_requires_requested_projection(self):
        compact = dict(self.envelope, Applications=[{"MatchedNames": ["Synthetic"]}])
        self.assertEqual(self.query(json.dumps(compact).encode(), projection="compact"), compact)
        for projection, row in (
            ("compact", {"MatchingEvidence": []}),
            ("full", {"MatchedNames": []}),
            ("full", {"MatchingEvidence": [], "MatchedNames": []}),
            ("compact", {}),
            ("compact", {"MatchedNames": "Synthetic"}),
        ):
            with self.subTest(projection=projection, row=row):
                with self.assertRaisesRegex(CatalogResultError, "Invalid catalog result projection"):
                    self.query(json.dumps(dict(self.envelope, Applications=[row])).encode(), projection=projection)

    def test_rejects_duplicate_properties_and_nonstandard_numbers(self):
        envelope = json.dumps(self.envelope)
        cases = {
            "duplicate envelope property": '{"Count": 1, ' + envelope[1:],
            "duplicate nested property": envelope[:-1] + ', "Extra": [{"Key": 1, "Key": 2}]}',
        }
        for constant in ("NaN", "Infinity", "-Infinity"):
            cases[f"{constant} in envelope"] = envelope[:-1] + f', "Extra": {constant}' + "}"
            cases[f"{constant} in nested array"] = (
                envelope[:-1] + f', "Extra": [{{"Values": [{constant}]}}]' + "}"
            )
        for name, stdout in cases.items():
            with self.subTest(name=name):
                with self.assertRaisesRegex(CatalogResultError, "^Invalid catalog result JSON$"):
                    self.query(stdout.encode("utf-8"))


class CatalogProcessTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.executable = Path(directory.name) / "synthetic catalog"
        self.catalog = PublishedCatalog("snapshot", REVISION, executable=self.executable)

    def executable_script(self, body):
        self.executable.write_text(
            f"#!{sys.executable}\nimport os, sys, time\n{body}\n", encoding="utf-8"
        )
        self.executable.chmod(0o700)

    def test_exact_byte_limit_with_split_unicode_and_stderr_pressure(self):
        result = {
            "SchemaVersion": 1, "CatalogRevision": REVISION, "Count": 1,
            "Applications": [{"MatchedNames": ["東京"]}],
        }
        data = json.dumps(result, ensure_ascii=False).encode()
        split = data.index("東".encode()) + 1
        data = data.rjust(32768 + len(data) - split)
        self.executable_script(f"""
sys.stderr.buffer.write(b'e' * 2000000)
sys.stdout.buffer.write({data!r})
""")
        with patch("tokenforge_catalog._MAX_STDOUT_BYTES", len(data)):
            self.assertEqual(self.catalog.search(projection="compact"), result)
        with patch("tokenforge_catalog._MAX_STDOUT_BYTES", len(data) - 1):
            with self.assertRaisesRegex(CatalogResultError, "smaller search page"):
                self.catalog.search(projection="compact")

    def test_one_excess_byte_stops_live_writer_before_eof(self):
        self.executable_script("os.write(1, b'x' * 101)\ntime.sleep(10)")
        with patch("tokenforge_catalog._MAX_STDOUT_BYTES", 100), \
                patch("tokenforge_catalog._TIMEOUT_SECONDS", 2):
            with self.assertRaisesRegex(CatalogResultError, "exceeds 100 bytes"):
                self.catalog.get_application("synthetic")

    def test_synchronous_search_in_running_loop(self):
        result = {"SchemaVersion": 1, "CatalogRevision": REVISION, "Count": 0, "Applications": []}
        self.executable_script(f"print({json.dumps(result)!r})")

        async def query():
            loop = asyncio.get_running_loop()
            threads = threading.active_count()
            self.assertEqual(self.catalog.search(), result)
            self.assertIs(asyncio.get_running_loop(), loop)
            self.assertEqual(threading.active_count(), threads)

        asyncio.run(query())

    @unittest.skipUnless(hasattr(asyncio, "SafeChildWatcher"), "Requires Unix SafeChildWatcher")
    def test_search_with_safe_child_watcher_on_caller_loop(self):
        self.executable_script("sys.exit(7)")

        async def query():
            loop = asyncio.get_running_loop()
            watcher = asyncio.SafeChildWatcher()
            asyncio.set_child_watcher(watcher)
            watcher.attach_loop(loop)
            try:
                with patch("tokenforge_catalog._TIMEOUT_SECONDS", 1):
                    with self.assertRaises(subprocess.CalledProcessError) as caught:
                        self.catalog.search()
                self.assertEqual(caught.exception.returncode, 7)
                self.assertIs(asyncio.get_child_watcher(), watcher)
                self.assertIs(asyncio.get_running_loop(), loop)
            finally:
                watcher.close()

        # Isolate the legacy watcher from the test runner's own policy.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            original = asyncio.get_event_loop_policy()
            try:
                asyncio.set_event_loop_policy(asyncio.DefaultEventLoopPolicy())
                asyncio.run(query())
            finally:
                asyncio.set_event_loop_policy(original)

    def test_keyboard_interrupt_reaps_running_child(self):
        pid_file = self.executable.with_suffix(".pid")
        self.executable_script(f"""
import signal
with open({str(pid_file)!r}, "w") as target:
    target.write(str(os.getpid()))
if os.getppid() == {os.getpid()}:
    os.kill(os.getppid(), signal.SIGINT)
time.sleep(10)
""")
        with self.assertRaises(KeyboardInterrupt):
            self.catalog.search()
        pid = int(pid_file.read_text())
        with self.assertRaises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)

    @unittest.skipUnless(sys.platform == "linux", "Uses Linux /proc descriptor counts")
    def test_inherited_pipes_do_not_retain_readers_after_timeout(self):
        # The direct child exits immediately. Keep both writers open in each
        # descendant until the temporary executable is removed at teardown.
        self.executable_script("""
pid = os.fork()
if pid:
    os.write(1, str(os.getpid()).encode())
    os.write(2, str(pid).encode())
    os._exit(0)
end = time.monotonic() + 8
while os.path.exists(__file__) and time.monotonic() < end:
    time.sleep(0.02)
os._exit(0)
""")

        def resources():
            return threading.active_count(), len(os.listdir("/proc/self/fd"))

        async def repeat():
            baseline = resources()
            with patch("tokenforge_catalog._TIMEOUT_SECONDS", 0.25):
                for attempt in range(4):
                    with self.subTest(attempt=attempt):
                        start = time.monotonic()
                        with self.assertRaises(subprocess.TimeoutExpired) as caught:
                            self.catalog.search()
                        self.assertLess(time.monotonic() - start, 1.5)
                        with self.assertRaises(ChildProcessError):
                            os.waitpid(int(caught.exception.stdout), os.WNOHANG)
                        os.kill(int(caught.exception.stderr), 0)
                        self.assertEqual(resources(), baseline)

        asyncio.run(repeat())

    def test_startup_uses_query_budget(self):
        self.executable_script("time.sleep(10)")
        # Simulate a launch returning after the deadline without a slow test.
        with patch("tokenforge_catalog.time") as clock:
            clock.monotonic.side_effect = [0, 31]
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                self.catalog.search()
        self.assertEqual(caught.exception.timeout, 30)

    def test_cleanup_timeout_preserves_overflow(self):
        self.executable_script("os.write(1, b'xx')\ntime.sleep(10)")
        wait = subprocess.Popen.wait

        def delayed_notification(process, timeout):
            wait(process, timeout=timeout)
            raise subprocess.TimeoutExpired(process.args, timeout)

        with patch("tokenforge_catalog._MAX_STDOUT_BYTES", 1), \
                patch.object(subprocess.Popen, "wait", autospec=True,
                             side_effect=delayed_notification) as cleanup:
            with self.assertRaisesRegex(CatalogResultError, "exceeds 1 byte"):
                self.catalog.search()
        self.assertEqual(cleanup.call_args.kwargs["timeout"], 0.25)

    def test_invalid_utf8_is_a_result_error(self):
        self.executable_script("os.write(1, bytes([255]))")
        with self.assertRaisesRegex(CatalogResultError, "Invalid catalog result JSON"):
            self.catalog.search()

    def test_nonzero_exit_preserves_bytes_and_bounds_diagnostics(self):
        self.executable_script("""
sys.stderr.buffer.write(b'problem' + b'x' * 2000000)
os.write(1, b'invalid json')
sys.exit(7)
""")
        with self.assertRaises(subprocess.CalledProcessError) as caught:
            self.catalog.search()
        error = caught.exception
        self.assertEqual(error.returncode, 7)
        self.assertEqual(error.code, "OperationFailed")
        for marker in (str(self.executable), "problem", "invalid json"):
            self.assertNotIn(marker, str(error) + repr(error))
        self.assertEqual(error.cmd[:3], [str(self.executable), "catalog", "search"])
        self.assertEqual(error.stdout, b"invalid json")
        self.assertEqual(error.stderr, b"problem".ljust(65536, b"x"))

    def test_timeout_during_read_and_after_pipe_eof_reaps_child(self):
        for close in (True, False):
            self.executable_script(f"""
os.write(1, str(os.getpid()).encode())
os.write(2, b'diagnostic')
if {close}:
    os.close(1)
    os.close(2)
time.sleep(10)
""")
            with self.subTest(close=close), patch("tokenforge_catalog._TIMEOUT_SECONDS", 0.5):
                with self.assertRaises(subprocess.TimeoutExpired) as caught:
                    self.catalog.search()
                error = caught.exception
                self.assertEqual(error.timeout, 0.5)
                self.assertEqual(error.code, "OperationFailed")
                self.assertNotIn(str(self.executable), str(error) + repr(error))
                self.assertNotIn("diagnostic", str(error) + repr(error))
                self.assertEqual(error.stderr, b"diagnostic")
                with self.assertRaises(ChildProcessError):
                    os.waitpid(int(error.stdout), os.WNOHANG)


if __name__ == "__main__":
    unittest.main()
