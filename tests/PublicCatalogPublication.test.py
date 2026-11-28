"""Exercise the publication gate against a disposable local Git remote."""

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location('publisher', SCRIPTS / 'Publish-TokenForgePublicCatalog.py')
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)

APP_ID = '00000001-0000-0000-c000-000000000000'


class PublicCatalogPublication(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = str(root / 'source')
        self.remote = str(root / 'remote.git')
        subprocess.check_call(['git', 'init', '-q', self.repo])
        subprocess.check_call(['git', 'init', '-q', '--bare', self.remote])
        self.enterContext(patch.object(publisher, 'DATA_URL', self.remote))
        for path, format_name, version in zip(publisher.CATALOG_FILES, (
            'TokenForgeApplicationMetadata', 'TokenForgeNonVerifiedApplications',
            'TokenForgeVerifiedApplicationEvidence',
        ), (2, 1, 1)):
            self.write(path, {'Format': format_name, 'SchemaVersion': version, 'Applications': {}})
        self.parent = self.commit('Reviewed baseline')
        self.git('push', self.remote, f'{self.parent}:{publisher.DATA_REF}')

    def git(self, *args):
        return subprocess.check_output(['git', '-C', self.repo, *args],
                                       stderr=subprocess.PIPE, text=True).strip()

    def write(self, path, document):
        (Path(self.repo) / path).write_text(json.dumps(document), encoding='utf-8')

    def update(self, path, **fields):
        doc = json.loads((Path(self.repo) / path).read_bytes())
        self.write(path, dict(doc, **fields))

    def commit(self, message):
        self.git('add', '.')
        return self.commit_index(message)

    def commit_index(self, message):
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test',
                 'commit', '-qm', message)
        return self.git('rev-parse', 'HEAD')

    def candidate(self):
        self.update(publisher.CATALOG_FILES[1], Applications={APP_ID: {'Disposition': 'Unverified'}})
        commit = self.commit('Add a public candidate')
        receipt = publisher.review(self.repo, self.parent, commit)
        return commit, receipt

    def test_review_and_publish_exact_bytes_and_reuse(self):
        candidate, receipt = self.candidate()
        parsed = json.loads(receipt)
        path = publisher.CATALOG_FILES[1]
        self.assertEqual(parsed['candidate'], candidate)
        self.assertEqual(parsed['expectedParent'], self.parent)
        self.assertTrue(parsed['changes'][path]['applications'][APP_ID]['added'])
        self.assertEqual(parsed['sha256'][path], hashlib.sha256((Path(self.repo) / path).read_bytes()).hexdigest())
        digest = hashlib.sha256(receipt).hexdigest()
        self.assertEqual(publisher.publish(self.repo, self.parent, candidate, digest)['status'], 'Published')
        self.assertEqual(publisher.publish(self.repo, self.parent, candidate, digest)['status'], 'AlreadyPublished')
        self.assertEqual(publisher.remote_tip(self.repo), candidate)

    def test_rejects_rewritten_read_or_push_destination(self):
        candidate, receipt = self.candidate()
        digest = hashlib.sha256(receipt).hexdigest()
        alternate = self.remote + '.alternate'
        subprocess.check_call(['git', 'init', '-q', '--bare', alternate])
        self.git('push', alternate, f'{self.parent}:{publisher.DATA_REF}')
        for rewrite in ('insteadOf', 'pushInsteadOf'):
            with self.subTest(rewrite=rewrite):
                key = f'url.{alternate}.{rewrite}'
                self.git('config', key, self.remote)
                try:
                    with self.assertRaisesRegex(ValueError, 'rewrites the reviewed publication destination'):
                        publisher.publish(self.repo, self.parent, candidate, digest)
                finally:
                    self.git('config', '--unset', key)
                self.assertEqual(publisher.remote_tip(self.repo), self.parent)
                with patch.object(publisher, 'DATA_URL', alternate):
                    self.assertEqual(publisher.remote_tip(self.repo), self.parent)

    def test_rejects_extra_gitlink_when_git_ignores_submodules(self):
        self.update(publisher.CATALOG_FILES[1], Applications={APP_ID: {'Disposition': 'Pending'}})
        self.git('add', '.')
        self.git('update-index', '--add', '--cacheinfo', f'160000,{self.parent},unreviewed-submodule')
        candidate = self.commit_index('Add a catalog entry and an unrelated gitlink')
        self.git('config', 'diff.ignoreSubmodules', 'all')
        with self.assertRaisesRegex(ValueError, 'only the public catalog files'):
            publisher.review(self.repo, self.parent, candidate)

    def test_wrong_digest_and_stale_parent(self):
        candidate, receipt = self.candidate()
        with self.assertRaisesRegex(ValueError, 'Approval digest'):
            publisher.publish(self.repo, self.parent, candidate, '0' * 64)
        self.assertEqual(publisher.remote_tip(self.repo), self.parent)
        self.git('push', self.remote, f'{candidate}:{publisher.DATA_REF}')
        self.git('reset', '--hard', self.parent)
        self.update(publisher.CATALOG_FILES[1], Applications={APP_ID: {'Disposition': 'Pending'}})
        competing = self.commit('A competing proposal')
        other_receipt = publisher.review(self.repo, self.parent, competing)
        with self.assertRaisesRegex(ValueError, 'Publication parent changed'):
            publisher.publish(self.repo, self.parent, competing, hashlib.sha256(other_receipt).hexdigest())
        self.assertEqual(publisher.remote_tip(self.repo), candidate)

    def test_lease_refuses_race_after_initial_read(self):
        candidate, receipt = self.candidate()
        self.git('reset', '--hard', self.parent)
        self.update(publisher.CATALOG_FILES[1], Applications={APP_ID: {'Disposition': 'Pending'}})
        competing = self.commit('A competing proposal')
        original_tip = publisher.remote_tip

        def move_after_read(repo):
            tip = original_tip(repo)
            if tip == self.parent:
                self.git('push', self.remote, f'{competing}:{publisher.DATA_REF}')
            return tip

        with patch.object(publisher, 'remote_tip', side_effect=move_after_read):
            with self.assertRaisesRegex(ValueError, 'Publication not confirmed'):
                publisher.publish(self.repo, self.parent, candidate, hashlib.sha256(receipt).hexdigest())
        self.assertEqual(publisher.remote_tip(self.repo), competing)

    def test_accepts_confirmation_after_lost_acknowledgement(self):
        candidate, receipt = self.candidate()
        original_run = subprocess.run

        def lose_push_result(args, **kwargs):
            result = original_run(args, **kwargs)
            if 'push' in args:
                raise subprocess.TimeoutExpired(args, kwargs['timeout'])
            return result

        with patch.object(publisher.subprocess, 'run', side_effect=lose_push_result):
            result = publisher.publish(self.repo, self.parent, candidate, hashlib.sha256(receipt).hexdigest())
        self.assertEqual(result['status'], 'Published')

    def test_rejects_extra_paths_and_non_direct_history(self):
        candidate, _ = self.candidate()
        (Path(self.repo) / 'private.log').write_text('synthetic local file', encoding='utf-8')
        descendant = self.commit('Add an unrelated file')
        with self.assertRaisesRegex(ValueError, 'directly on the expected parent'):
            publisher.review(self.repo, self.parent, descendant)
        with self.assertRaisesRegex(ValueError, 'only the public catalog files'):
            publisher.review(self.repo, candidate, descendant)

    def test_rejects_verified_application_without_evidence(self):
        self.update(publisher.CATALOG_FILES[0], Applications={APP_ID: {'AppId': APP_ID}})
        with self.assertRaisesRegex(ValueError, 'exactly match verified evidence'):
            publisher.review(self.repo, self.parent, self.commit('Unverified promotion'))

    def test_rejects_executable_catalog_file(self):
        path = publisher.CATALOG_FILES[1]
        self.update(path, Applications={APP_ID: {'Disposition': 'Pending'}})
        (Path(self.repo) / path).chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'regular, non-executable file'):
            publisher.review(self.repo, self.parent, self.commit('Change catalog mode'))

    def test_rejects_timestamp_only_update(self):
        self.update(publisher.CATALOG_FILES[0], UpdatedAt='2026-11-28')
        with self.assertRaisesRegex(ValueError, 'no semantic catalog changes'):
            publisher.review(self.repo, self.parent, self.commit('Touch the clock'))


if __name__ == '__main__':
    unittest.main()
