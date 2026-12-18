"""Collect and deliver a bounded audit queue using separately authorized local identities."""

import argparse
import base64
from datetime import timedelta
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from candidate_metadata import valid_labels
from collect import ROOT, app_id_is_canonical, collection_end, decode, gather, utc
from directory_provisioning import scan_directory
from report import update_review_issue, utc as parse_utc, valid_ids
from review_ci import enrich_candidates, issue_call
from workload_http import graph_token_reader
from tokenforge_offline_catalog import OfflineCatalog

spec = importlib.util.spec_from_file_location('catalog_publisher', ROOT / 'scripts/Publish-TokenForgePublicCatalog.py')
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)

ISSUE = '151'
DAYS = 2
MAX_ARTIFACT = 65536
GRAPH_ID = '00000003-0000-0000-c000-000000000000'
AUDIT_ROLES = {'Application.Read.All', 'AuditLog.Read.All'}
FORMAT = 'TokenForgeLocalAuditCandidates'


def approved_audit_reader(raw, tenant, client, now):
    if (not app_id_is_canonical(tenant) or not app_id_is_canonical(client)
            or not re.fullmatch(rb'[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', raw)):
        raise ValueError('Expected the configured audit workload identity')
    payload = raw.split(b'.')[1]
    claims = decode(base64.urlsafe_b64decode(payload + b'=' * (-len(payload) % 4)))
    if not isinstance(claims, dict):
        raise ValueError('Invalid Graph token claims')
    roles = claims.get('roles')
    expiry = claims.get('exp')
    # This checks the expected token binding locally. Graph authenticates the token.
    if (claims.get('tid') != tenant or claims.get('appid', claims.get('azp')) != client
            or claims.get('aud') not in (GRAPH_ID, 'https://graph.microsoft.com', 'https://graph.microsoft.com/')
            or claims.get('iss') not in (f'https://sts.windows.net/{tenant}/',
                                         f'https://login.microsoftonline.com/{tenant}/v2.0')
            or 'scp' in claims or claims.get('idtyp', 'app') != 'app'
            or not isinstance(roles, list) or len(roles) != len(AUDIT_ROLES)
            or any(not isinstance(role, str) or role not in AUDIT_ROLES for role in roles)
            or len(set(roles)) != len(roles)
            or type(expiry) is not int or expiry <= now.timestamp()):
        raise ValueError('Graph token does not match the approved workload and audit roles')
    return graph_token_reader(raw.decode('ascii'), include_directory_audit=True)


def collect(repo, commit, tenant, get, end):
    catalog = OfflineCatalog(repo, commit)
    known = catalog.app_ids(catalog.partition(True)['Applications'], catalog.partition(False)['Applications'])
    sign_ins = gather(get, end, DAYS, known, coverage={})
    directory = scan_directory(get, end, DAYS, known, coverage={})
    packet = {'format': FORMAT, 'version': 1, 'catalogCommit': commit,
              'since': utc(end - timedelta(days=DAYS)), 'until': utc(end),
              'coverage': 'requested-windows-terminal;retention-unknown', 'appIds': sign_ins}
    enrich_candidates({'TF_AUDIT_TENANT_ID': tenant}, packet, set(directory['appIds']), get, {'lookupCount': 0})
    raw = publisher.canonical_json(packet)
    if len(raw) > MAX_ARTIFACT:
        raise ValueError('Candidate packet exceeds the local handoff bound')
    return raw


def deliver(raw, pin, commit, node, now, api):
    if not re.fullmatch(r'[0-9a-f]{64}', pin) or hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError('Candidate packet digest mismatch')
    packet = decode(raw)
    if (not isinstance(packet, dict)
            or packet.keys() != {'format', 'version', 'catalogCommit', 'since', 'until', 'coverage', 'appIds', 'labels'}
            or packet['format'] != FORMAT or type(packet['version']) is not int or packet['version'] != 1
            or packet['catalogCommit'] != commit
            or packet['coverage'] != 'requested-windows-terminal;retention-unknown'):
        raise ValueError('Unexpected candidate packet')
    until = parse_utc(packet['until'])
    if not now - timedelta(days=DAYS) <= until <= now or parse_utc(packet['since']) != until - timedelta(days=DAYS):
        raise ValueError('Candidate packet time window mismatch')
    labels = packet['labels']
    if (not isinstance(labels, dict) or labels.keys() != valid_ids(packet['appIds'])
            or not all(valid_labels(label) for label in labels.values())):
        raise ValueError('Invalid candidate packet labels')
    update_review_issue({'TF_REVIEW_ISSUE': ISSUE, 'TF_REVIEW_ISSUE_NODE': node}, labels, api, labeled=True)


def private_packet(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('Expected a private candidate packet')
        data = stream.read(MAX_ARTIFACT + 1)
    if len(data) > MAX_ARTIFACT:
        raise ValueError('Candidate packet exceeds the local handoff bound')
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True, help='Local Git repository for pinned catalog objects')
    modes = parser.add_subparsers(dest='mode', required=True)
    reader = modes.add_parser('collect', help='Read the audit workload access token on stdin')
    reader.add_argument('--tenant', required=True)
    reader.add_argument('--client', required=True)
    writer = modes.add_parser('deliver', help='Use the separately configured issue-only GitHub credential')
    writer.add_argument('--packet', type=Path, required=True)
    writer.add_argument('--sha256', required=True)
    writer.add_argument('--issue-node', required=True)
    args = parser.parse_args()
    try:
        if any(name.startswith('GIT_') for name in os.environ):
            raise ValueError('Run without inherited Git overrides')
        if args.mode == 'collect' and 'GH_TOKEN' in os.environ:
            raise ValueError('The audit collector must not receive an issue credential')
        now = collection_end()
        commit = publisher.remote_tip(args.repo)
        if args.mode == 'deliver':
            deliver(private_packet(args.packet), args.sha256, commit, args.issue_node, now, issue_call)
        else:
            raw_token = sys.stdin.buffer.read(16386)
            if len(raw_token) > 16385:
                raise ValueError('Audit workload access token exceeds its bound')
            token = raw_token.removesuffix(b'\n')
            if not token or len(token) > 16384:
                raise ValueError('Unexpected audit workload access token')
            get = approved_audit_reader(token, args.tenant, args.client, now)
            subprocess.run([*publisher.publication_git(args.repo), 'fetch', '--quiet', '--no-tags',
                            '--no-write-fetch-head', publisher.DATA_URL, commit], check=True, timeout=60,
                           capture_output=True, env={**os.environ, 'GIT_TERMINAL_PROMPT': '0'})
            sys.stdout.buffer.write(collect(args.repo, commit, args.tenant, get, now))
    except (KeyError, OSError, TypeError, ValueError, OverflowError, subprocess.SubprocessError):
        parser.exit(1, 'Local sign-in review stopped. No credentials or provider details were logged.\n')


if __name__ == '__main__':
    main()
