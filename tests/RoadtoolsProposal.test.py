import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/New-TokenForgeRoadtoolsProposal.py"
TARGET = Path("roadtx/roadtools/roadtx/firstpartyscopes.json")
APP = "11111111-1111-1111-1111-111111111111"
RESOURCE = "22222222-2222-2222-2222-222222222222"
SCOPE = "Fixture.Exact"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class RoadtoolsProposal(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.repo = self.root / "upstream"
        self.repo.mkdir()
        self.git("init", "-q")
        self.target = self.repo / TARGET
        self.target.parent.mkdir(parents=True)
        self.baseline = (
            '{\r\n  "apps": {"%s": {"scopes": {"%s": [\r\n'
            '    "Fixture.Existing"\r\n  ]}}},\r\n  "unrelated": "unchanged"\r\n}'
        ).encode() % (APP.encode(), RESOURCE.encode())
        self.target.write_bytes(self.baseline)
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "Synthetic upstream")
        self.commit = self.git("rev-parse", "HEAD").stdout.decode().strip()
        self.evidence = self.root / "claim.json"
        self.retained = self.root / "public-source.txt"
        self.approval = self.root / "approval.json"
        self.retained.write_text(f"Fixture public claim: {APP} can request {SCOPE} on {RESOURCE}.\n")
        self.claim = {
            "kind": "public-exact-app-resource-scope",
            "derivation": "independent-public-source",
            "source_url": "https://example.org/public-claim",
            "subject": {"app_id": APP, "resource_id": RESOURCE, "scope": SCOPE},
            "sha256": sha256(self.retained.read_bytes()),
            "reviewer": "fixture evidence reviewer",
            "decision": "accept",
        }
        self.corroboration = self.root / "corroboration.json"
        self.corroboration_bytes = self.root / "corroboration.txt"
        self.corroboration_bytes.write_text(f"Independent fixture: resource {RESOURCE} lists {SCOPE} for {APP}.\n")
        self.second_claim = self.claim | {
            "source_url": "https://example.net/independent-claim",
            "sha256": sha256(self.corroboration_bytes.read_bytes()),
        }
        self.flags = {
            "repo": self.repo, "commit": self.commit, "baseline-sha256": sha256(self.baseline),
            "app-id": APP, "resource-id": RESOURCE, "scope": SCOPE,
            "evidence": self.evidence, "evidence-bytes": self.retained,
            "corroboration": self.corroboration, "corroboration-bytes": self.corroboration_bytes,
        }

    def git(self, *args, **kwargs):
        return subprocess.run(["git", "-C", str(self.repo), *args],
                              check=True, capture_output=True, **kwargs)

    def invoke(self, code=0, **overrides):
        self.evidence.write_text(json.dumps(self.claim))
        self.corroboration.write_text(json.dumps(self.second_claim))
        flags = self.flags | overrides
        cli = [item for key, value in flags.items() if value is not None
               for item in (f"--{key}", str(value))]
        process = subprocess.run([sys.executable, str(SCRIPT), *cli], capture_output=True)
        self.assertEqual(process.returncode, code, process.stderr + process.stdout)
        return json.loads(process.stdout)

    def rejected(self, reason, **overrides):
        result = self.invoke(code=1, **overrides)
        self.assertEqual(result["status"], "no-proposal")
        self.assertIn(reason, result["reason"])
        self.assertNotIn("diff", result)
        return result

    def snapshot(self):
        return {path.relative_to(self.repo): path.read_bytes()
                for path in self.repo.rglob("*") if path.is_file()}

    def test_exact_patch_from_commit_without_repository_writes(self):
        self.target.write_text("dirty checkout deliberately differs from the pinned object")
        before = self.snapshot()
        proposal = self.invoke()
        self.assertEqual(before, self.snapshot())
        self.assertEqual(proposal["status"], "proposal")
        self.assertEqual(proposal["preflight"], "eligible-local-draft")
        self.assertEqual(proposal["corroboration"], self.second_claim)
        self.assertIsNone(proposal["approval"])
        self.assertEqual(proposal["baseline"]["commit"], self.commit)
        self.assertEqual(proposal["baseline"]["path"], TARGET.as_posix())
        patch = proposal["diff"].encode()
        self.assertEqual(proposal["binding"]["diff_sha256"], sha256(patch))

        # Apply the generated diff to a separate disposable copy, never the input repository.
        checkout = self.root / "patch-check"
        copy = checkout / TARGET
        copy.parent.mkdir(parents=True)
        copy.write_bytes(self.baseline)
        subprocess.run(["git", "apply", "--no-index", "-"], cwd=checkout, input=patch,
                       check=True, capture_output=True)
        self.assertEqual(copy.read_bytes(), self.baseline.replace(
            b'"Fixture.Existing"', b'"Fixture.Existing",\r\n    "Fixture.Exact"'))

    def test_separate_approval_rejects_stale_bindings(self):
        binding = self.invoke()["binding"]
        decision = {"reviewer": "fixture proposal reviewer", "decision": "approve", "binding": binding}
        self.approval.write_text(json.dumps(decision))
        self.assertEqual(self.invoke(approval=self.approval)["approval"]["reviewer"], decision["reviewer"])
        for field in binding:
            with self.subTest(field=field):
                self.approval.write_text(json.dumps(decision | {"binding": binding | {field: "0" * 64}}))
                self.rejected("binding mismatch", approval=self.approval)
        self.approval.write_text(json.dumps(decision))
        self.claim["source_url"] += "-changed"
        self.rejected("binding mismatch", approval=self.approval)
        self.claim["source_url"] = self.claim["source_url"].removesuffix("-changed")
        self.second_claim["reviewer"] = "different reviewer"
        self.rejected("binding mismatch", approval=self.approval)

    def test_evidence_must_independently_corroborate_exact_subject(self):
        original = self.second_claim.copy()
        cases = [
            ({}, {"corroboration": None}, "retained bytes are required"),
            ({"subject": original["subject"] | {"scope": SCOPE.lower()}}, {}, "subject mismatch"),
            ({"decision": "pending"}, {}, "reviewer acceptance"),
            ({"source_url": self.claim["source_url"]}, {}, "distinct source URL"),
            ({"sha256": self.claim["sha256"]}, {"corroboration-bytes": self.retained}, "distinct retained bytes"),
            ({}, {"corroboration-bytes": self.retained}, "evidence SHA-256 mismatch"),
        ]
        for change, overrides, reason in cases:
            with self.subTest(reason=reason):
                self.second_claim = original | change
                result = self.rejected(reason, **overrides)
                self.assertEqual(result["preflight"], "insufficient-or-ambiguous-evidence")
                self.assertNotIn("binding", result)

    def test_already_in_pinned_upstream_needs_no_evidence(self):
        self.target.write_text("the working copy no longer has the existing scope")
        before = self.snapshot()
        result = self.rejected("already exists", scope="Fixture.Existing", evidence=None,
                               corroboration=None, approval=self.root / "missing.json")
        self.assertEqual(result["preflight"], "already-in-upstream")
        self.assertEqual(result["baseline"]["commit"], self.commit)
        self.assertEqual(result["subject"]["scope"], "Fixture.Existing")
        self.assertEqual(before, self.snapshot())
        self.assertNotIn("binding", result)

    def test_rejects_unacceptable_evidence(self):
        original = self.claim.copy()
        for change, reason in [
            ({"source_url": "https://github.com/example/ROADtools-fork"}, "circular"),
            ({"derivation": "derived-from-roadtools"}, "independent public provenance"),
            ({"kind": "observed-token-scopes"}, "exact app/resource/scope"),
            ({"kind": "resource-scope-definition"}, "exact app/resource/scope"),
            ({"subject": original["subject"] | {"resource_id": APP}}, "subject mismatch"),
            ({"sha256": "0" * 64}, "evidence SHA-256 mismatch"),
            ({"decision": "pending"}, "reviewer acceptance"),
        ]:
            with self.subTest(change=change):
                self.claim = original | change
                self.rejected(reason)
        self.rejected("retained bytes are required", evidence=None)

    def test_rejects_malformed_or_nonpublic_source_urls(self):
        for url, reason in [
            ("https://127.0.0.1/claim", "nonpublic HTTPS IP address"),
            ("https://example.org:invalid/claim", "invalid HTTPS authority"),
            ("https://example.org:65536/claim", "invalid HTTPS port"),
            ("https://example.org:0/claim", "invalid HTTPS port"),
            ("https://example.org:/claim", "invalid HTTPS authority"),
            ("https://[2606:4700::1111]extra/claim", "invalid HTTPS authority"),
            ("https://[::ffff:127.0.0.1]/claim", "nonpublic HTTPS IP address"),
            ("https://[fe80::1]/claim", "nonpublic HTTPS IP address"),
            ("https://224.0.0.1/claim", "nonpublic HTTPS IP address"),
            ("https://127.1/claim", "nonpublic HTTPS hostname"),
            ("https://0x7f000001/claim", "nonpublic HTTPS hostname"),
            ("https://api.Localhost./claim", "nonpublic HTTPS hostname"),
            ("https://api.home.arpa/claim", "nonpublic HTTPS hostname"),
            ("https://api.internal/claim", "nonpublic HTTPS hostname"),
            ("https://intranet/claim", "nonpublic HTTPS hostname"),
            ("https://example.org\t/claim", "expected a public HTTPS source URL"),
        ]:
            with self.subTest(url=url):
                self.claim["source_url"] = url
                self.rejected(reason)

    def test_accepts_public_source_authority_syntax_offline(self):
        for url in ("https://example.org.:443/claim", "https://[2606:4700::1111]/claim"):
            with self.subTest(url=url):
                self.claim["source_url"] = url
                self.assertEqual(self.invoke()["evidence"]["source_url"], url)

    def test_cli_syntax_error_uses_stderr_and_exit_two(self):
        process = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True)
        self.assertEqual(process.returncode, 2)
        self.assertEqual(process.stdout, b"")
        self.assertIn(b"required", process.stderr)

    def test_rejects_invalid_baseline_and_scope(self):
        self.rejected("full lowercase commit", commit=self.commit[:12])
        self.rejected("baseline SHA-256 mismatch", **{"baseline-sha256": "0" * 64})
        self.rejected("invalid exact scope", scope=".default")
        self.rejected("must already exist under this app", scope="Fixture.Existing", **{"resource-id": APP})


if __name__ == "__main__":
    unittest.main()
