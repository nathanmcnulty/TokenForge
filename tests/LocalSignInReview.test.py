import base64
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

SOURCE = Path(__file__).resolve().parents[1] / 'examples' / 'signin-review'
sys.path.insert(0, str(SOURCE))
import review_local

CATALOG_COMMIT = 'e' * 40
PREVIOUS_CATALOG = 'b' * 40
APP = '33333333-3333-4333-8333-333333333333'
PROMOTED = '44444444-4444-4444-8444-444444444444'
TENANT = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
LABELS = ['sign-in', 'audience unknown', 'publisher unknown']


class LocalCandidateTests(unittest.TestCase):
    def test_combined_collection_reuses_bounds_and_only_emits_normalized_candidates(self):
        end = datetime(2026, 12, 18, tzinfo=timezone.utc)
        seen = []

        def provider(url):
            path = urlsplit(url).path
            seen.append(path)
            if path == '/beta/auditLogs/signIns':
                query = parse_qs(urlsplit(url).query)['$filter'][0]
                if "interactiveUser'" in query and "nonInteractiveUser'" not in query and '2026-12-16T00:00:00Z' in query:
                    return {'value': [{'appId': APP, 'signInEventTypes': ['interactiveUser'],
                                       'createdDateTime': '2026-12-16T00:00:01Z', 'userDisplayName': 'private data'}]}
                return {'value': []}
            if path == '/v1.0/auditLogs/directoryAudits':
                return {'value': []}
            if path == f"/v1.0/servicePrincipals(appId='{APP}')":
                return {'appId': APP, 'servicePrincipalType': 'Application', 'private': 'private data'}
            self.fail('Unexpected provider request')

        with patch.object(review_local, 'OfflineCatalog') as catalog:
            catalog.return_value.app_ids.return_value = set()
            catalog.return_value.partition.return_value = {'Applications': []}
            packet = review_local.collect('fixture', CATALOG_COMMIT, TENANT, provider, end)
            result = json.loads(packet)
            self.assertEqual(result['labels'], {APP: LABELS})
            self.assertEqual(result['catalogCommit'], CATALOG_COMMIT)
            self.assertNotIn(b'private data', packet)
            self.assertNotIn(TENANT.encode(), packet)
            self.assertEqual(seen.count('/beta/auditLogs/signIns'), 8)
            self.assertEqual(seen.count('/v1.0/auditLogs/directoryAudits'), 2)
            with self.assertRaises(ValueError):
                review_local.collect('fixture', CATALOG_COMMIT, TENANT, lambda _: {}, end)

    def test_only_approved_app_only_graph_token_is_accepted(self):
        now = datetime(2026, 12, 18, tzinfo=timezone.utc)
        claims = {'tid': TENANT, 'appid': APP, 'aud': review_local.GRAPH_ID,
                  'iss': f'https://sts.windows.net/{TENANT}/', 'exp': int(now.timestamp()) + 300,
                  'roles': ['AuditLog.Read.All', 'Application.Read.All']}

        def token(**overrides):
            payload = base64.urlsafe_b64encode(json.dumps(claims | overrides).encode()).rstrip(b'=')
            return b'header.' + payload + b'.signature'

        with patch.object(review_local, 'graph_token_reader') as reader:
            self.assertIs(review_local.approved_audit_reader(token(), TENANT, APP, now), reader.return_value)
            for change in ({'tid': APP}, {'appid': PROMOTED}, {'aud': 'https://management.azure.com'},
                           {'scp': 'User.Read'}, {'exp': int(now.timestamp())}, {'roles': ['Application.Read.All']}):
                with self.assertRaises(ValueError):
                    review_local.approved_audit_reader(token(**change), TENANT, APP, now)
            reader.assert_called_once_with(token().decode(), include_directory_audit=True)

    def test_delivery_requires_exact_fresh_packet_before_issue_access(self):
        now = datetime(2026, 12, 18, tzinfo=timezone.utc)
        packet = {'format': review_local.FORMAT, 'version': 1, 'catalogCommit': CATALOG_COMMIT,
                  'since': '2026-12-16T00:00:00Z', 'until': '2026-12-18T00:00:00Z',
                  'coverage': 'requested-windows-terminal;retention-unknown', 'appIds': [APP],
                  'labels': {APP: LABELS}}
        raw = json.dumps(packet).encode()
        pin = sha256(raw).hexdigest()
        api = Mock()
        with patch.object(review_local, 'update_review_issue') as update:
            for bad_pin, bad_commit, later in ((('0' * 64), CATALOG_COMMIT, now),
                                                (pin, PREVIOUS_CATALOG, now),
                                                (pin, CATALOG_COMMIT, now.replace(day=21))):
                with self.assertRaises(ValueError):
                    review_local.deliver(raw, bad_pin, bad_commit, 'fixture', later, api)
            update.assert_not_called()
            review_local.deliver(raw, pin, CATALOG_COMMIT, 'fixture', now, api)
            update.assert_called_once_with({'TF_REVIEW_ISSUE': '151', 'TF_REVIEW_ISSUE_NODE': 'fixture'},
                                          {APP: LABELS}, api, labeled=True)


if __name__ == '__main__':
    unittest.main()
