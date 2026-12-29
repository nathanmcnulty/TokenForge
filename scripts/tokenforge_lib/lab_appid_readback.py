"""Read the pinned issue queue and collect validated lab readback checkpoints."""

from pathlib import Path
import re
import subprocess
import tempfile
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from tokenforge_lib.lab_files import private_path, write_json
from tokenforge_offline_catalog import decode

ISSUE = 151
ISSUE_OWNER_ID = 6653432
OUTCOMES = {'MicrosoftOwner', 'Missing', 'ManagedIdentity', 'OtherPrincipalType',
            'OwnerUnavailable', 'OwnerOutsideRegistry', 'CreationRefused'}
AUDIENCES = {'AzureADMyOrg', 'AzureADMultipleOrgs', 'AzureADandPersonalMicrosoftAccount',
             'PersonalMicrosoftAccount'}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_queue(node_id):
    opener = build_opener(ProxyHandler({}), NoRedirect())
    url = f'https://api.github.com/repos/nathanmcnulty/TokenForge/issues/{ISSUE}'
    request = Request(url, headers={'User-Agent': 'TokenForge-lab-readback', 'Accept': 'application/vnd.github+json'})
    with opener.open(request, timeout=15) as response:
        raw = response.read(262145)
    if len(raw) > 262144:
        raise ValueError('Issue snapshot exceeds 256 KiB')
    row = decode(raw)
    if (row.get('node_id') != node_id or row.get('state') != 'open' or 'pull_request' in row
            or (row.get('user') or {}).get('id') != ISSUE_OWNER_ID):
        raise ValueError('The pinned review issue is unavailable')
    return {'issue': {key: row[key] for key in ('number', 'html_url', 'updated_at', 'body', 'node_id')}}


def validate_rows(result, selected):
    if not isinstance(result, dict) or result.keys() != {'rows', 'failure'} or not isinstance(result['rows'], list):
        raise ValueError('Invalid lookup response')
    rows, failure = result['rows'], result['failure']
    if (failure is not None and failure not in ('LookupFailed', 'RegistrationUncertain') or len(rows) > len(selected)
            or (failure is None) != (len(rows) == len(selected))):
        raise ValueError('Inconsistent lookup completion')
    for row, expected in zip(rows, selected):
        if (not isinstance(row, dict) or row.keys() != {'appId', 'outcome', 'audience'}
                or row['appId'] != expected or row['outcome'] not in OUTCOMES
                or (row['audience'] is not None and
                    (row['outcome'] != 'MicrosoftOwner' or row['audience'] not in AUDIENCES))):
            raise ValueError('Unexpected AppId or lookup evidence fields')
    return rows


def failure_phase(error):
    if not isinstance(error, subprocess.CalledProcessError) or not isinstance(error.stderr, bytes):
        return None
    match = re.fullmatch(
        rb'Lab AppId verification stopped during '
        rb'(Configuration|PasskeyAuthentication|GraphAuthorization|IdentityBinding|LabReadback)'
        rb'\. Details suppressed\.\r?\n(?:AADSTS[0-9]{4,9}\r?\n)?', error.stderr)
    return match[1].decode('ascii') if match else None


def readback(state, config, selected, registration_ids=()):
    with tempfile.TemporaryDirectory(prefix='.auth-', dir=state) as work:
        request = Path(work) / 'request.json'
        write_json(request, {'config': config, 'appIds': selected, 'registrationIds': list(registration_ids)})
        script = Path(__file__).resolve().parents[1] / 'Read-TokenForgeLabAppIdBatch.ps1'
        try:
            result = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-File', str(script),
                                     '-RequestPath', str(request)], check=True, capture_output=True,
                                    stdin=subprocess.DEVNULL, timeout=540)
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
            rows = []
            for index in range(len(selected)):
                path = Path(work) / f'row-{index}.json'
                if not path.exists():
                    break
                with private_path(path).open('rb') as stream:
                    raw = stream.read(1025)
                if len(raw) > 1024:
                    raise ValueError('Oversized lookup checkpoint')
                rows.append(decode(raw))
            if not rows:
                raise
            failure = None
            if len(rows) < len(selected):
                failure = 'RegistrationUncertain' if selected[len(rows)] in registration_ids else 'LookupFailed'
            recovered = {'rows': rows, 'failure': failure}
            validate_rows(recovered, selected)
            return recovered
        return decode(result.stdout)


def draft_records(rows, pin, day):
    records = []
    for index, row in enumerate(rows):
        binding = {'appId': row['appId'], 'observedOn': day, 'receiptSha256': pin,
                   'recordLocator': f'readback.json#/rows/{index}'}
        if row['outcome'] == 'MicrosoftOwner':
            records.append(dict(binding, outcome='MicrosoftOwner', source='ServicePrincipalOwner',
                                receiptId=f'{pin}-{index}-owner'))
            if row['audience'] is not None:
                records.append(dict(binding, outcome='Audience', source='DeclaredAudience', audience=row['audience'],
                                    receiptId=f'{pin}-{index}-audience'))
        elif row['outcome'] == 'ManagedIdentity':
            records.append(dict(binding, outcome='ManagedIdentity', source='ServicePrincipalType',
                                receiptId=f'{pin}-{index}-type'))
        elif row['outcome'] == 'CreationRefused':
            records.append(dict(binding, outcome='Inconclusive', source='CreationRefusal',
                                receiptId=f'{pin}-{index}-creation'))
    return records
