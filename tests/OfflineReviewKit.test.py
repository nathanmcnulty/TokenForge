"""Qualify source selection and run the fictional review from an extracted kit."""

import ast
from graphlib import TopologicalSorter
import hashlib
from importlib.util import module_from_spec, resolve_name, spec_from_file_location
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import warnings
from zipfile import ZIP_STORED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[1]
PRODUCER = ROOT / 'scripts/New-TokenForgeOfflineReviewKit.py'
RECEIVER = ROOT / 'scripts/Expand-TokenForgeOfflineReviewKit.py'
REVIEW = 'scripts/Run-TokenForgeCatalogReview.py'
REPORT = 'scripts/Report-TokenForgeCatalogRefresh.py'
AUDIENCE = 'scripts/Stage-TokenForgeCatalogAudienceReview.py'
FIXTURE = 'examples/offline-catalog-review/make_fixture.py'
KIT_COMMANDS = {
    'Compare-TokenForgeObservedClientAudits',
    'Measure-TokenForgeObservedClientAudit',
    'Measure-TokenForgeVerifiedCoverage',
    'Replay-TokenForgeGrantConsentAudit',
    Path(REVIEW).stem,
    Path(REPORT).stem,
    Path(AUDIENCE).stem,
}

DATA = {
    'THIRD-PARTY-NOTICES.md',
    'docs/offline-catalog-review.md',
    'docs/offline-review-kit.md',
    'docs/walkthroughs/offline-catalog-review.md',
    FIXTURE,
    'examples/offline-catalog/snapshot/applications.json',
    'examples/offline-catalog/snapshot/applications.non-verified.json',
    'examples/offline-catalog/snapshot/applications.verified-evidence.json',
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(path):
    return sha(Path(path).read_bytes())


def local_env(root):
    return {
        'PATH': os.environ.get('PATH', os.defpath), 'HOME': str(root), 'LC_ALL': 'C',
        'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
        'GIT_ALLOW_PROTOCOL': '', 'GIT_TERMINAL_PROMPT': '0',
        'GIT_AUTHOR_NAME': 'Fixture', 'GIT_AUTHOR_EMAIL': 'fixture@example.invalid',
        'GIT_COMMITTER_NAME': 'Fixture', 'GIT_COMMITTER_EMAIL': 'fixture@example.invalid',
    }


def review_import_graph(entries):
    scripts = ROOT / 'scripts'
    by_module = {}
    for path in scripts.rglob('*.py'):
        parts = path.relative_to(scripts).with_suffix('').parts
        if any(not (scripts.joinpath(*parts[:index]) / '__init__.py').is_file()
               for index in range(1, len(parts))):
            continue
        name = '.'.join(parts[:-1] if path.stem == '__init__' else parts)
        by_module[name] = path
    pending = list(entries)
    graph = {}
    while pending:
        module = pending.pop()
        path = by_module[module]
        if path in graph:
            continue
        dependencies = set()
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.ImportFrom):
                name = node.module or ''
                if node.level:
                    package = module if path.stem == '__init__' else module.rpartition('.')[0]
                    name = resolve_name('.' * node.level + name, package)
                names = [name, *(f'{name}.{alias.name}' for alias in node.names)]
            elif isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            else:
                continue
            for name in names:
                if name.split('.')[0] in {'importlib', 'runpy'}:
                    raise AssertionError(f'Dynamic imports in {path.name}: {name}')
                parts = name.split('.')
                for index in range(1, len(parts) + 1):
                    dependency = '.'.join(parts[:index])
                    if dependency in by_module and dependency != module:
                        if not all(part.isidentifier() for part in parts[:index]):
                            raise AssertionError(f'CLI imported by {path.name}: {dependency}')
                        dependencies.add(dependency)
        graph[path] = {by_module[name] for name in dependencies}
        pending.extend(dependencies)
    return graph


def review_source_paths():
    return {path.relative_to(ROOT).as_posix() for path in review_import_graph(KIT_COMMANDS)}


def fictional_workflow(kit, work):
    """Run all three rounds and compare local and pack replay receipts."""
    def run(script, *args, stdout=subprocess.PIPE, git_overrides=None):
        return subprocess.run(
            [sys.executable, '-s', '-B', str(kit / script), *args],
            env=local_env(work) | (git_overrides or {}), cwd=work, timeout=45, stdout=stdout, stderr=subprocess.PIPE,
        )

    def cli(script, *args, git_overrides=None):
        process = run(script, *args, git_overrides=git_overrides)
        if process.returncode:
            raise AssertionError(process.stderr.decode())
        return process.stdout

    reason = 'Fictional candidate.'

    def reject_draft(*args, stdout=subprocess.PIPE):
        process = run(AUDIENCE, 'draft-acceptance', *args, stdout=stdout)
        if process.returncode == 0 or process.stdout or reason.encode() in process.stderr:
            raise AssertionError('Failed drafts must emit no JSON and keep the reason private')

    def git(*args):
        return subprocess.check_output(['git', '-C', catalog, *args], env=local_env(work))

    cli(FIXTURE, 'fixture')
    catalog = work / 'fixture/catalog'
    commit = git('rev-parse', 'HEAD').decode().strip()
    repo = ['--catalog-repo', catalog]
    readback = pin(work / 'fixture/readback.json')
    plan = cli(REVIEW, 'draft-plan', *repo, '--catalog-commit', commit, '--input-dir', 'fixture',
               '--as-of', '2026-01-04', '--approved-configuration-readback', 'readback.json', readback)
    plan_path = work / 'fixture/draft.json'
    plan_path.write_bytes(plan)
    baseline = work / 'fixture/baseline.json'
    prepared = json.loads(cli(REVIEW, 'prepare', *repo, '--plan', plan_path, '--plan-sha256', sha(plan),
                              '--baseline', baseline, '--baseline-sha256', pin(baseline), '--output', 'prepared'))
    prepared_pin = prepared['bundleSha256']
    selection = ['--bundle', 'prepared', '--bundle-sha256', prepared_pin]
    case, = json.loads(cli(REVIEW, 'cases', *selection, '--actionable'))['cases']
    cli(REVIEW, 'cases', *selection, '--case-id', case['caseId'])
    acceptance = work / 'acceptance.json'
    acceptance.write_text(json.dumps({
        'format': 'TokenForgePrivateAudienceAcceptance', 'schemaVersion': 1,
        'reviewBundleSha256': prepared_pin, 'acceptedOn': '2026-01-04',
        'decisions': [{
            'caseId': case['caseId'], 'caseEvidenceSha256': case['evidenceSha256'],
            'claimSha256': case['eligibleClaimSha256'][0], 'reason': reason,
        }],
    }, sort_keys=True, indent=2) + '\n')
    candidate_selection = ['--review-bundle', 'prepared', '--review-bundle-sha256', prepared_pin]
    candidate = cli(AUDIENCE, 'stage', *repo, *candidate_selection, '--acceptance', acceptance,
                    '--acceptance-sha256', pin(acceptance), '--output', 'candidate')
    candidate_pin = pin(work / 'candidate/BUNDLE.json')
    if json.loads(candidate)['candidateBundleSha256'] != candidate_pin:
        raise AssertionError('The stage receipt must report the candidate manifest pin')
    verified = cli(AUDIENCE, 'verify', *repo, *candidate_selection, '--candidate', 'candidate',
                   '--candidate-sha256', candidate_pin)
    if verified != candidate:
        raise AssertionError('The pinned candidate must reproduce the stage receipt')
    options = ['--accepted-on', '2026-01-04', '--accept', case['caseId'], case['eligibleClaimSha256'][0], reason]
    refs, objects = git('show-ref'), git('count-objects', '-v')
    draft = cli(AUDIENCE, 'draft-acceptance', *repo, *candidate_selection, *options)
    if draft != acceptance.read_bytes():
        raise AssertionError('Draft bytes must reproduce the equivalent manual acceptance')
    draft_path = work / 'draft-acceptance.json'
    draft_path.write_bytes(draft)
    drafted_candidate = cli(AUDIENCE, 'stage', *repo, *candidate_selection, '--acceptance', draft_path,
                            '--acceptance-sha256', pin(draft_path), '--output', 'drafted-candidate')
    if drafted_candidate != candidate:
        raise AssertionError('Staging the draft and manual acceptance must produce the same candidate')
    reject_draft(*repo, *candidate_selection, *options[:-2], '0' * 64, reason)
    reject_draft(*repo, *candidate_selection, *options, *options[2:])
    reject_draft(*repo, *candidate_selection, '--accepted-on', '2026-01-03', *options[2:])
    reject_draft(*repo, *candidate_selection[:-1], '0' * 64, *options)
    reject_draft(*repo, *candidate_selection, *options, '--unexpected', reason)
    for misplaced in ('--rebase', '--unexpected'):
        sentinel = 'PrivateReasonSentinel'
        process = run(AUDIENCE, misplaced, 'draft-acceptance', *repo, *candidate_selection,
                      *options, '--mistyped-reason', sentinel)
        if process.returncode != 2 or process.stdout or sentinel.encode() in process.stderr:
            raise AssertionError('Malformed draft invocations must redact the private reason')
    if Path('/dev/full').exists():
        with open('/dev/full', 'wb') as full:
            reject_draft(*repo, *candidate_selection, *options, stdout=full)
    if (refs, objects) != (git('show-ref'), git('count-objects', '-v')):
        raise AssertionError('Drafting and staging must leave the source repository untouched')
    decisions = cli(REVIEW, 'draft-decisions', *selection, '--decided-on', '2026-01-04',
                    '--decision', case['caseId'], 'acknowledged', 'Reviewed both fictional observations.')
    decisions_path = work / 'decisions.json'
    decisions_path.write_bytes(decisions)
    reviewed = json.loads(cli(REVIEW, 'review', *selection, '--decisions', decisions_path,
                              '--decisions-sha256', sha(decisions), '--output', 'reviewed'))
    reviewed_pin = reviewed['bundleSha256']
    filtered = cli(REVIEW, 'cases', '--bundle', 'reviewed', '--bundle-sha256', reviewed_pin,
                   '--actionable', '--previous-candidate', 'candidate',
                   '--previous-candidate-sha256', candidate_pin)
    if json.loads(filtered)['count'] != 0:
        raise AssertionError('The previous candidate must exclude the already accepted case')
    later = json.loads(cli(REVIEW, 'prepare', *repo, '--plan', plan_path, '--plan-sha256', sha(plan),
                           '--previous', 'reviewed', '--previous-sha256', reviewed_pin, '--output', 'later'))
    later_pin = later['bundleSha256']
    cli(REVIEW, 'verify', '--bundle', 'later', '--bundle-sha256', later_pin)
    cli(REVIEW, 'replay', *repo, '--bundle', 'later', '--bundle-sha256', later_pin)
    report = cli(REPORT, *repo, '--review-bundle', 'later', '--review-bundle-sha256', later_pin,
                 '--metadata-coverage')
    rounds = ['--round', 'prepared', prepared_pin, '--round', 'reviewed', reviewed_pin,
              '--round', 'later', later_pin]
    local = cli(REVIEW, 'replay-chain', *repo, *rounds)
    exported = json.loads(cli(REVIEW, 'export-chain', *repo, *rounds,
                               '--include-catalog', '--output', 'exported'))
    previous = ['--previous-candidate', 'candidate', '--previous-candidate-sha256', candidate_pin]
    followup = ['--review-bundle', 'reviewed', '--review-bundle-sha256', reviewed_pin]
    reject_draft(*repo, *followup, *previous, *options)  # The observation is already accepted.
    readback_path = work / 'fixture/readback.json'
    newer_readback = json.loads(readback_path.read_bytes())
    newer_readback['records'].append(newer_readback['records'][-1] | {'observedOn': '2026-01-05'})
    readback_path.write_text(json.dumps(newer_readback))
    plan_path.write_bytes(cli(REVIEW, 'draft-plan', *repo, '--catalog-commit', commit,
                              '--input-dir', 'fixture', '--as-of', '2026-01-05',
                              '--approved-configuration-readback', 'readback.json', pin(readback_path)))
    newer = json.loads(cli(REVIEW, 'prepare', *repo, '--plan', plan_path, '--plan-sha256', pin(plan_path),
                           '--previous', 'prepared', '--previous-sha256', prepared_pin, '--output', 'newer'))
    newer_pin = newer['bundleSha256']
    newer_case, = json.loads(cli(REVIEW, 'cases', '--bundle', 'newer', '--bundle-sha256', newer_pin,
                                 '--actionable', *previous))['cases']
    newer_context = ['--review-bundle', 'newer', '--review-bundle-sha256', newer_pin, *previous]
    draft_path.write_bytes(cli(AUDIENCE, 'draft-acceptance', *repo, *newer_context,
                               '--accepted-on', '2026-01-05',
                               '--accept', newer_case['caseId'], newer_case['eligibleClaimSha256'][0], reason))
    continued = json.loads(cli(AUDIENCE, 'stage', *repo, *newer_context, '--acceptance', draft_path,
                               '--acceptance-sha256', pin(draft_path), '--output', 'continued'))
    if continued['parentCommit'] != json.loads(candidate)['candidateCommit']:
        raise AssertionError('The follow-up draft must stage onto the prior private candidate')

    git('commit', '--quiet', '--allow-empty', '-m', 'Advance fictional public catalog')
    new_commit = git('rev-parse', 'HEAD').decode().strip()
    plan_path.write_bytes(cli(REVIEW, 'draft-plan', *repo, '--catalog-commit', new_commit,
                              '--input-dir', 'fixture', '--as-of', '2026-01-05'))
    advanced = json.loads(cli(REVIEW, 'prepare', *repo, '--plan', plan_path, '--plan-sha256', pin(plan_path),
                              '--previous', 'prepared', '--previous-sha256', prepared_pin, '--output', 'advanced'))
    carry = ['--review-bundle', 'advanced', '--review-bundle-sha256', advanced['bundleSha256']]
    carry_context = [*repo, *carry, *previous, '--rebase']
    draft_args = ['draft-acceptance', *carry_context, '--accepted-on', '2026-01-05']
    draft_path.write_bytes(cli(AUDIENCE, *draft_args))
    if json.loads(draft_path.read_bytes())['decisions'] != []:
        raise AssertionError('Carry-only drafting must not select observations')
    stage_args = ['stage', *carry_context, '--acceptance', draft_path, '--acceptance-sha256', pin(draft_path)]
    rebased_raw = cli(AUDIENCE, *stage_args, '--output', 'rebased')
    rebased = json.loads(rebased_raw)
    if rebased['parentCommit'] != new_commit or rebased['changedApps'] != 1:
        raise AssertionError('The carry-only draft must stage onto the new public pin')
    external_objects = work / 'external-objects'
    external_objects.mkdir()
    source_git = catalog / '.git'
    source_state = git('show-ref'), git('count-objects', '-v')
    inherited_dir = {'GIT_DIR': str(source_git)}
    if cli(AUDIENCE, *draft_args, git_overrides=inherited_dir) != draft_path.read_bytes():
        raise AssertionError('Inherited GIT_DIR must not affect the draft')
    if source_state != (git('show-ref'), git('count-objects', '-v')):
        raise AssertionError('A draft must not import objects into the source catalog')
    inherited_storage = inherited_dir | {
        'GIT_OBJECT_DIRECTORY': str(external_objects),
        'GIT_ALTERNATE_OBJECT_DIRECTORIES': str(source_git / 'objects'),
    }
    if cli(AUDIENCE, *draft_args, git_overrides=inherited_storage) != draft_path.read_bytes():
        raise AssertionError('Inherited object storage must not affect the draft')
    if cli(AUDIENCE, *stage_args, '--output', 'rebased-isolated', git_overrides=inherited_storage) != rebased_raw:
        raise AssertionError('Inherited object storage must not affect candidate bytes')
    if source_state != (git('show-ref'), git('count-objects', '-v')) or any(external_objects.iterdir()):
        raise AssertionError('Candidate operations must leave source and external Git storage untouched')
    reject_draft(*repo, *carry, *previous[:-1], '0' * 64, '--rebase', '--accepted-on', '2026-01-05')
    reject_draft(*repo, *carry, '--rebase', '--accepted-on', '2026-01-05')
    (work / 'exported').rename(work / 'moved')
    catalog.rename(work / 'unused-catalog')
    receipt = cli(REVIEW, 'replay-chain', '--catalog-pack', 'moved/catalog.pack',
                  '--catalog-pack-sha256', exported['catalogPackSha256'],
                  '--chain-manifest', 'moved/chain.json', '--chain-manifest-sha256', exported['manifestSha256'])
    return local, receipt, report, exported


class OfflineReviewKitTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory(prefix='tokenforge-kit-test-')
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.source = self.root / 'source'
        self.source.mkdir()
        self.expected = review_source_paths() | DATA
        self.git('init', '--quiet', '--template=', '--object-format=sha1')
        for name in self.expected:
            member = self.source / name
            member.parent.mkdir(parents=True, exist_ok=True)
            member.write_bytes((ROOT / name).read_bytes())
        (self.source / 'tracked-outside-allowlist.txt').write_text('excluded')
        self.commit = self.seal('Seal toolkit source')

    def git(self, *args):
        return subprocess.check_output(['git', '-C', self.source, *args], env=local_env(self.root))

    def seal(self, message):
        self.git('add', '-A')
        self.git('commit', '--quiet', '-m', message)
        return self.git('rev-parse', 'HEAD').decode().strip()

    def produce(self, commit, name, *, repo=None):
        return subprocess.run(
            [sys.executable, '-s', '-B', PRODUCER, '--source-repo', repo or self.source,
             '--source-commit', commit, '--output-directory', self.root / name],
            env=local_env(self.root), cwd=self.root, capture_output=True, timeout=30,
        )

    def build(self, name):
        process = self.produce(self.commit, name)
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        result = json.loads(process.stdout)
        archive = self.root / name / 'TokenForge-offline-review-kit.zip'
        self.assertEqual(result, {'sourceCommit': self.commit, 'archive': archive.name,
                                  'bytes': archive.stat().st_size, 'sha256': pin(archive)})
        return archive

    def test_exact_scope_and_reproducibility_with_replaced_commit_and_dirty_tree(self):
        first = self.build('first')
        (self.source / REVIEW).write_text('changed committed bytes')
        replacement = self.seal('Create a different tip')
        self.git('replace', self.commit, replacement)
        (self.source / REVIEW).write_text('changed working tree bytes')
        (self.source / 'private.json').write_text('untracked')
        second = self.build('second')
        self.assertEqual(first.read_bytes(), second.read_bytes())
        self.assertFalse(any('Publish-' in name or 'Roadtools' in name for name in self.expected))
        with ZipFile(second) as zipfile:
            self.assertEqual(zipfile.namelist(), sorted(self.expected | {'MANIFEST.json'}))
            manifest = json.loads(zipfile.read('MANIFEST.json'))
            self.assertEqual(manifest['sourceCommit'], self.commit)
            self.assertEqual(manifest['format'], 'TokenForgeOfflineReviewKit')
            self.assertEqual(manifest['schemaVersion'], 1)
            self.assertEqual(set(manifest['files']), self.expected)
            for entry in zipfile.infolist():
                self.assertEqual(entry.date_time, (1980, 1, 1, 0, 0, 0))
                self.assertEqual(entry.external_attr >> 16, stat.S_IFREG | 0o600)
                self.assertEqual(entry.compress_type, ZIP_STORED)
                if entry.filename != 'MANIFEST.json':
                    raw = zipfile.read(entry)
                    self.assertEqual(raw, (ROOT / entry.filename).read_bytes())
                    self.assertEqual(manifest['files'][entry.filename], {'bytes': len(raw), 'sha256': sha(raw)})

    def test_local_review_dependencies_are_normal_modules_without_cycles(self):
        graph = review_import_graph(KIT_COMMANDS | {
            PRODUCER.stem, RECEIVER.stem, 'Compare-TokenForgeRoadtoolsCatalog', 'New-TokenForgeRuntimePackages',
        })
        self.assertEqual(set(TopologicalSorter(graph).static_order()), set(graph))

    def test_legacy_source_layout_uses_its_original_allowlist(self):
        legacy = DATA | {f'scripts/{name}.py' for name in KIT_COMMANDS} | {
            'scripts/tokenforge_catalog_candidate.py', 'scripts/tokenforge_catalog_metadata.py',
            'scripts/tokenforge_offline_catalog.py', 'scripts/tokenforge_refresh_sources.py',
        }
        for name in self.expected - legacy:
            (self.source / name).unlink()
        # The shared package can already exist at a legacy source pin.
        initializer = 'scripts/tokenforge_lib/__init__.py'
        (self.source / initializer).write_bytes((ROOT / initializer).read_bytes())
        packaging = 'scripts/New-TokenForgeRuntimePackages.py'
        (self.source / packaging).write_bytes(b'# Historical packaging source fixture\n')
        incomplete = self.seal('Remove modular dependencies')
        process = self.produce(incomplete, 'incomplete-modular')
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout, b'')
        self.assertIn(b'missing kit files', process.stderr)
        self.assertFalse((self.root / 'incomplete-modular').exists())

        (self.source / REVIEW).write_bytes(
            b"# Historical review source fixture\n"
            b"promote_output = import_module('New-TokenForgeRuntimePackages').promote_output\n")
        self.commit = self.seal('Seal historical source layout')
        with ZipFile(self.build('historical')) as archive:
            self.assertEqual(set(archive.namelist()), legacy | {packaging, 'MANIFEST.json'})

    def test_failed_requests_leave_existing_data_and_no_staging(self):
        existing = self.root / 'collision'
        existing.symlink_to('missing')
        original = self.source / REVIEW
        original.unlink()
        missing = self.seal('Remove required source file')
        original.symlink_to('missing')
        symlink = self.seal('Replace required source file with a symlink')
        blob = self.git('rev-parse', f'{self.commit}:{REPORT}').decode().strip()
        for commit, name in [('HEAD', 'symbolic'), ('0' * 40, 'absent'), (blob, 'blob'),
                             (missing, 'missing'), (symlink, 'symlink'), (self.commit, 'collision'),
                             (self.commit, 'missing-parent/kit')]:
            with self.subTest(name=name):
                process = self.produce(commit, name)
                self.assertNotEqual(process.returncode, 0)
                self.assertEqual(process.stdout, b'')
                self.assertTrue(process.stderr)
                self.assertFalse((self.root / name).exists())
                self.assertFalse(list(self.root.glob('.tokenforge-kit-*')))
        self.assertTrue(existing.is_symlink())
        self.assertEqual(os.readlink(existing), 'missing')

    def test_rejects_resolving_40_hex_abbreviation_in_sha256_repository(self):
        repo = self.root / 'sha256-source'
        repo.mkdir()

        def git(*args):
            return subprocess.check_output(['git', '-C', repo, *args], env=local_env(self.root))

        git('init', '--quiet', '--template=', '--object-format=sha256')
        for name in self.expected:
            member = repo / name
            member.parent.mkdir(parents=True, exist_ok=True)
            member.write_bytes((self.source / name).read_bytes())
        git('add', '--all')
        git('commit', '--quiet', '-m', 'Seal SHA-256 toolkit source')
        commit = git('rev-parse', 'HEAD').decode().strip()
        self.assertEqual(len(commit), 64)
        abbreviation = commit[:40]
        self.assertEqual(git('rev-parse', '--verify', abbreviation).decode().strip(), commit)
        process = self.produce(abbreviation, 'sha256-kit', repo=repo)
        self.assertEqual(process.returncode, 1)
        self.assertEqual(process.stdout, b'')
        self.assertIn(b'source repository must use SHA-1', process.stderr)
        self.assertFalse((self.root / 'sha256-kit').exists())
        self.assertFalse(list(self.root.glob('.tokenforge-kit-*')))

    def test_extracted_workflow_and_pack_replay(self):
        archive = self.build('delivery')
        kit = self.root / 'extracted'
        process = receive(RECEIVER, archive, self.commit, kit)
        self.assertEqual(process.returncode, 0, process.stderr.decode())
        work = self.root / 'recipient'
        work.mkdir()
        local, receipt, report, _ = fictional_workflow(kit, work)
        self.assertEqual(local, receipt)
        self.assertEqual(len(json.loads(receipt)['rounds']), 3)
        self.assertTrue(json.loads(report))


def receive(receiver, archive, commit, output, *, digest=None):
    return subprocess.run(
        [sys.executable, '-I', '-B', receiver, archive, '--archive-sha256', digest or pin(archive),
         '--source-commit', commit, '--output-directory', output],
        env={'PATH': ''}, cwd=output.parent, capture_output=True, timeout=30,
    )


class RecipientTests(unittest.TestCase):
    COMMIT = '691f25b7baf61b1093a14eebeaf406ab80805f33'

    def setUp(self):
        scratch = TemporaryDirectory(prefix='tokenforge-recipient-test-')
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.receiver = self.root / RECEIVER.name
        self.receiver.write_bytes(RECEIVER.read_bytes())
        self.archive = self.root / 'received.zip'
        self.output = self.root / 'result'
        self.payload = {'source/one.py': b'raise SystemExit(91)\n', 'data/two.json': b'{}'}
        self.manifest = {
            'format': 'TokenForgeOfflineReviewKit', 'schemaVersion': 1, 'sourceCommit': self.COMMIT,
            'files': {name: {'bytes': len(raw), 'sha256': sha(raw)} for name, raw in self.payload.items()},
        }

    def write_zip(self, *, payload=None, manifest=None, extra=()):
        files = self.payload if payload is None else payload
        if manifest is None:
            manifest = json.dumps(self.manifest).encode()
        with ZipFile(self.archive, 'w') as archive:
            items = [('MANIFEST.json', manifest), *files.items()]
            for name, raw, mode in [*((name, raw, stat.S_IFREG) for name, raw in items), *extra]:
                entry = ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = (mode | 0o600) << 16
                with warnings.catch_warnings():
                    warnings.filterwarnings('ignore', message='Duplicate name:')
                    archive.writestr(entry, raw)

    def assert_rejected(self, reason, *, commit=COMMIT, digest=None):
        result = receive(self.receiver, self.archive, commit, self.output, digest=digest)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b'')
        self.assertIn(reason, result.stderr)
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob('.tokenforge-*')))

    def test_historical_v1_layout_with_standalone_receiver(self):
        self.write_zip()
        result = receive(self.receiver, self.archive, self.COMMIT, self.output)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout), {
            'archiveSha256': pin(self.archive), 'sourceCommit': self.COMMIT,
            'payloadFiles': 2, 'payloadBytes': sum(map(len, self.payload.values())),
        })
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        for name, raw in self.payload.items():
            self.assertEqual((self.output / name).read_bytes(), raw)
            self.assertEqual(stat.S_IMODE((self.output / name).stat().st_mode), 0o600)

    def test_archive_and_source_pins(self):
        self.archive.write_bytes(b'invalid ZIP')
        self.assert_rejected(b'Archive SHA-256 mismatch', digest='0' * 64)
        self.write_zip()
        self.assert_rejected(b'Source commit mismatch', commit='0' * 40)
        self.assert_rejected(b'full lowercase', commit=self.COMMIT.upper())

    def test_manifest_strictness(self):
        manifest = json.dumps(self.manifest).encode()
        cases = [
            (b'{', b'Invalid manifest JSON'),
            (manifest.replace(b'"schemaVersion": 1', b'"schemaVersion": true'), b'Invalid v1 manifest'),
            (manifest.replace(b'"bytes": 2', b'"bytes": 2, "bytes": 2'), b'Duplicate JSON key'),
            (manifest.replace(b'"bytes": 2', b'"bytes": NaN'), b'Invalid JSON constant'),
            (manifest.replace(b'data/two.json', b'data/missing.json'), b'inventory mismatch'),
            (manifest.replace(b'"bytes": 2', b'"bytes": 3'), b'member size'),
        ]
        for raw, reason in cases:
            with self.subTest(reason=reason):
                self.write_zip(manifest=raw)
                self.assert_rejected(reason)

    def test_payload_tampering_rolls_back_after_earlier_file(self):
        self.write_zip(payload={**self.payload, 'data/two.json': b'[]'})
        self.assert_rejected(b'Payload size or SHA-256 mismatch')

    def test_unsafe_duplicate_and_nonnormal_members(self):
        for name, mode, reason in [
            ('../escape', stat.S_IFREG, b'Unsafe'),
            ('/absolute', stat.S_IFREG, b'Unsafe'),
            ('data/./alias', stat.S_IFREG, b'Unsafe'),
            ('data//alias', stat.S_IFREG, b'Unsafe'),
            ('data/two.json', stat.S_IFREG, b'duplicate'),
            ('DATA/other.json', stat.S_IFREG, b'Aliased'),
            ('data', stat.S_IFREG, b'inventory'),
            ('link', stat.S_IFLNK, b'Invalid'),
            ('directory/', stat.S_IFDIR, b'Unsafe'),
            ('extra', stat.S_IFREG, b'inventory mismatch'),
        ]:
            with self.subTest(name=name):
                self.write_zip(extra=[(name, b'x', mode)])
                self.assert_rejected(reason)
        self.write_zip(extra=[('nul-suffix', b'x', stat.S_IFREG)])
        self.archive.write_bytes(self.archive.read_bytes().replace(b'nul-suffix', b'nul\x00suffix'))
        self.assert_rejected(b'Unsafe')

    def test_size_limits_before_reading_members(self):
        with self.archive.open('wb') as stream:
            stream.truncate(64 * 1024 * 1024 + 1)
        self.assert_rejected(b'size limit', digest='0' * 64)
        self.write_zip(manifest=b' ' * (1024 * 1024 + 1))
        self.assert_rejected(b'Invalid or duplicate ZIP member')

    def test_existing_destination_and_collision_during_promotion(self):
        self.write_zip()
        self.output.symlink_to('missing')
        self.assert_rejected(b'Output already exists')
        self.assertEqual(os.readlink(self.output), 'missing')
        self.output.unlink()

        spec = spec_from_file_location('receiver', self.receiver)
        receiver = module_from_spec(spec)
        spec.loader.exec_module(receiver)
        promote = receiver.promote_output

        def collide(staging, output):
            output.mkdir()
            promote(staging, output)

        with patch.object(receiver, 'promote_output', collide):
            with self.assertRaises(FileExistsError):
                receiver.expand(self.archive, pin(self.archive), self.COMMIT, self.output)
        self.assertEqual(list(self.output.iterdir()), [])
        self.assertFalse(list(self.root.glob('.tokenforge-*')))


if __name__ == '__main__':
    unittest.main()
