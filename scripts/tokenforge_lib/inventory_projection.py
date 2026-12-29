"""Project typed public and private evidence into an inventory and review queue."""

import collections
import json
from pathlib import Path
import re
from urllib.parse import parse_qs, urlsplit

from .inventory_inputs import HASH, guid, namespace_id, sha, text


OWNER_TENANTS = {'f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47', 'cdc5aeea-15c5-4db6-b079-fcadd2505dc2'}
EVENT_TYPES = {'interactiveUser', 'nonInteractiveUser', 'servicePrincipal', 'managedIdentity'}
KINDS = {'Permission', 'AppRole', 'DirectoryRole', 'AAGUID', 'SKU'}

INVENTORY_COMMAND = Path(__file__).resolve().parents[1] / 'New-TokenForgeFirstPartyInventory.py'
INVENTORY_MODULES = (Path(__file__).resolve(), Path(__file__).with_name('inventory_inputs.py').resolve())


def add(target, field, value):
    if value not in target[field]:
        target[field].append(value)


def name(target, value):
    if value:
        add(target, 'Names', text(value))


def fact(target, field, evidence, **details):
    add(target, field, {'Evidence': evidence, **details})


def add_public_claims(row, ledger, graph, definitions):
    def claim(target, attrs, historical=False):
        name(target, attrs.get('Name'))
        for c in attrs.get('SourceClaims', []):
            # Only public provenance fields survive, never arbitrary source payload.
            safe = {k: text(c[k]) for k in ('Evidence', 'Location', 'Name') if c.get(k)}
            if safe:
                add(target, 'HistoricalClaims' if historical else 'PublicClaims', safe)
        if attrs.get('Ownership') in ('PublishedMicrosoftOwner', 'VerifiedMicrosoftOwner'):
            # Public ledger ownership strings are still public claims, not directory proof.
            fact(target, 'OwnershipEvidence', 'PublicMicrosoftOwnershipHint', Value=attrs['Ownership'])
        if attrs.get('MetadataConflicts'):
            add(target, 'ReviewReasons', 'ConflictingPublicClaims')
    if ledger.get('Format') != 'TokenForgeApplicationMetadata' or ledger.get('SchemaVersion') != 2:
        raise ValueError('Unexpected public ledger format.')
    for app_id, app in ledger['Applications'].items():
        target = row(app_id)
        for origin, record in app.get('Records', {}).items():
            claim(target, record.get('Attributes', {}))
            provenance = {'Origin': text(origin), 'Historical': False}
            for key in ('ContentSha256', 'FirstSeenAt', 'LastSeenAt', 'CurrentVersionFirstSeenAt'):
                if record.get(key):
                    provenance[key] = text(record[key])
            add(target, 'RecordProvenance', provenance)
            for previous in record.get('PreviousVersions', []):
                claim(target, previous.get('Attributes', {}), historical=True)
                provenance = {'Origin': text(origin), 'Historical': True}
                for key in ('ContentSha256', 'FirstSeenAt', 'LastSeenAt'):
                    if previous.get(key):
                        provenance[key] = text(previous[key])
                add(target, 'RecordProvenance', provenance)
    # A source-bound permission definition is positive identifier evidence, not a deletion instruction.
    resource = guid(graph['ResourceId'])
    resource_row = row(resource)
    fact(resource_row, 'EntityEvidence', 'PublishedApiPermissionDefinition', Kind='ApiResource')
    permission_source = (text(graph['Source']['Repository']) + '/blob/' + text(graph['Source']['Commit']) + '/' + text(graph['Source']['Path']) if isinstance(graph['Source'], dict) else text(graph['Source']))
    for key, kind in [('delegatedScopesList', 'Permission'), ('applicationScopesList', 'AppRole')]:
        for definition in graph['Permissions'][key]:
            target = row(guid(definition['id']), 'Identifier')
            fact(target, 'NonAppDefinitions', 'PinnedGraphPermissionDefinition', Kind=kind,
                 Label=text(definition['value']), ResourceAppId=resource, Source=permission_source)
    for document in definitions:
        if document.get('Format') != 'TokenForgeIdentifierDefinitions' or document.get('SchemaVersion') != 1:
            raise ValueError('Unexpected identifier definition document.')
        for definition in document['Definitions']:
            if set(definition) != {'Kind', 'Id', 'Label', 'Source', 'SourceSha256', 'Evidence'} or definition['Kind'] not in KINDS or not HASH.fullmatch(definition['SourceSha256']):
                raise ValueError('Invalid positive definition provenance.')
            target = row(guid(definition['Id']), 'Identifier')
            fact(target, 'NonAppDefinitions', text(definition['Evidence']), Kind=definition['Kind'],
                 Label=text(definition['Label']), Source=text(definition['Source']), SourceSha256=definition['SourceSha256'])


def add_directory_evidence(row, inventory):
    directory_by_object = collections.defaultdict(set)
    directory_by_identifier = collections.defaultdict(set)
    if inventory:
        for obj in inventory.get('DirectoryObjects', []):
            app_id, object_id = guid(obj['AppId']), guid(obj['ServicePrincipalObjectId'])
            directory_by_object[object_id].add(app_id)
            directory_by_identifier[app_id].add(app_id)
            for identifier in obj.get('IdentifierUris', []):
                directory_by_identifier[text(identifier)].add(app_id)
            target = row(object_id, 'ServicePrincipalObjectId')
            fact(target, 'EntityEvidence', 'PrivateDirectoryObjectMapping', Kind='ServicePrincipalObject')
            add(target, 'Relationships', {'Kind': 'RepresentsAppId', 'AppId': app_id})
            app = row(app_id)
            add(app, 'Relationships', {'Kind': 'DirectoryServicePrincipal', 'ServicePrincipalObjectId': object_id})
        for app in inventory['Applications']:
            target = row(guid(app['AppId']))
            name(target, app.get('Name'))
            if app.get('Registration') == 'Present':
                directory_by_identifier[app['AppId']].add(app['AppId'])
                for identifier in app.get('IdentifierUris', []):
                    directory_by_identifier[text(identifier)].add(app['AppId'])
                fact(target, 'EntityEvidence', 'PrivateDirectoryApplication', Kind='Application')
                if app.get('Ownership') == 'VerifiedMicrosoftOwner' and app.get('OwnerTenantId') in OWNER_TENANTS:
                    fact(target, 'OwnershipEvidence', 'VerifiedMicrosoftDirectoryOwner', CapturedAt=inventory.get('CapturedAt'))
                elif app.get('Ownership') == 'VerifiedMicrosoftOwner':
                    add(target, 'ReviewReasons', 'DirectoryOwnerClaimWithoutMatchingOwnerTenant')
            if app.get('Registration') == 'Present' and (app.get('DelegatedScopeDefinitions') or app.get('AppRoleDefinitions')):
                fact(target, 'EntityEvidence', 'PrivateDirectoryResourceDefinition', Kind='ApiResource')
            elif app.get('IsResourceCandidate'):
                fact(target, 'EntityEvidence', 'PublishedResourceHint', Kind='ResourceCandidate')
            for uri in app.get('IdentifierUris', []):
                identifier = row(text(uri), 'ResourceIdentifier')
                add(identifier, 'Relationships', {'Kind': 'DirectoryResourceIdentifierFor' if app.get('Registration') == 'Present' else 'PublishedResourceIdentifierHint', 'AppId': app['AppId']})
                add(target, 'Relationships', {'Kind': 'ResourceIdentifier', 'Value': uri})
            for key, kind in [('DelegatedScopeDefinitions', 'Permission'), ('AppRoleDefinitions', 'AppRole')]:
                if app.get('Registration') != 'Present':
                    continue
                for definition in app.get(key, []):
                    if not definition.get('Id'):
                        continue
                    target_definition = row(guid(definition['Id']), 'Identifier')
                    fact(target_definition, 'NonAppDefinitions', 'PrivateDirectoryPermissionDefinition', Kind=kind,
                         Label=text(definition.get('Value') or definition['Id']), ResourceAppId=app['AppId'])
    return directory_by_object, directory_by_identifier


def add_signin_evidence(row, signins, tenant, directory_by_object, directory_by_identifier, notices):
    coverage = []
    for summary in signins:
        if not tenant or summary.get('TenantFingerprint') != tenant:
            raise ValueError('Sign-in tenant context does not match selected inventory.')
        requested = summary.get('EventTypes', [])
        if not isinstance(requested, list) or not set(requested) <= EVENT_TYPES:
            raise ValueError('Invalid sign-in event type coverage.')
        coverage_detail = {key: summary.get('Coverage', {}).get(key) for key in ('WindowEnumeration', 'RetentionAvailability', 'RawEventsRetained') if key in summary.get('Coverage', {})}
        by_type = summary.get('Coverage', {}).get('ByEventType', {})
        if not by_type:
            counts = collections.Counter()
            for app in summary.get('Applications', []):
                for entry in app.get('EventTypeCounts', []):
                    if entry.get('Value') in EVENT_TYPES and type(entry.get('Count')) is int and entry['Count'] >= 0:
                        counts[entry['Value']] += entry['Count']
            by_type = {key: {'RecordCount': count} for key, count in counts.items()}
            if counts:
                coverage_detail['CountSource'] = 'LegacyAggregatedApplicationSummaries'
        coverage_detail['ByEventType'] = {}
        for event_type in sorted(EVENT_TYPES & set(by_type)):
            entry = by_type[event_type]
            safe = {}
            if type(entry.get('RecordCount')) is int and entry['RecordCount'] >= 0:
                safe['RecordCount'] = entry['RecordCount']
            for field in ('FirstObservedAt', 'LastObservedAt'):
                if entry.get(field) is not None:
                    safe[field] = text(entry[field], 64)
            coverage_detail['ByEventType'][event_type] = safe
        coverage.append({'Since': summary.get('Since'), 'Until': summary.get('Until'), 'EventTypes': sorted(requested),
                         'Enumeration': summary.get('Enumeration', 'Unknown'),
                         'AllFourEventTypesRequested': set(requested) == EVENT_TYPES,
                         'Coverage': coverage_detail})
        if summary.get('Enumeration') != 'Complete' or set(requested) != EVENT_TYPES:
            notices.append('PartialSignInCoverage')
        for app in summary.get('Applications', []):
            target = row(guid(app['AppId']))
            fact(target, 'ObservedSignIn', 'ObservedSignInNotOwnershipOrIssuance', Count=app.get('SignInCount', 0),
                 RequestedEventTypes=sorted(requested),
                 ObservedEventTypeCounts=[{'EventType': entry['Value'], 'Count': entry['Count']} for entry in app.get('EventTypeCounts', []) if entry.get('Value') in EVENT_TYPES and type(entry.get('Count')) is int and entry['Count'] >= 0],
                 Since=summary.get('Since'), Until=summary.get('Until'))
            fact(target, 'EntityEvidence', 'ObservedClientAppId', Kind='ClientApplication')
            for count in app.get('ResourceCounts', []):
                raw = row(text(count['Value']), 'SignInResourceId')
                add(raw, 'ReviewReasons', 'LegacyResourceIdNamespaceUnmapped')
                if type(count.get('Count')) is int and count['Count'] >= 0:
                    fact(raw, 'ObservedSignIn', 'LegacyRawResourceIdNotAppIdOrAudience', Count=count['Count'], ClientAppId=app['AppId'])
        for observation in summary.get('IdentifierObservations', []):
            # Sign-in extension supplies typed observations; ambiguous raw resource IDs stay ambiguous.
            identifier = observation.get('Identifier') or observation.get('Value')
            namespace = observation.get('Namespace') or observation.get('Kind') or {'appId': 'ClientAppId', 'resourceId': 'SignInResourceId', 'servicePrincipalId': 'SignInServicePrincipalId', 'resourceServicePrincipalId': 'ResourceServicePrincipalObjectId'}.get(observation.get('Field'))
            if namespace in ('ClientAppId', 'AppId', 'ResourceAppId'):
                target = row(guid(identifier))
                fact(target, 'ObservedSignIn', 'TypedSignInIdentifier', Role=namespace)
            elif namespace in ('ResourceServicePrincipalObjectId', 'ClientServicePrincipalObjectId', 'ServicePrincipalObjectId'):
                target = row(guid(identifier), 'ServicePrincipalObjectId')
                mapped = sorted(directory_by_object.get(identifier, set()))
                if len(mapped) == 1:
                    add(target, 'Relationships', {'Kind': 'ResolvedFromDirectory', 'AppId': mapped[0]})
                else:
                    add(target, 'ReviewReasons', 'MissingOrAmbiguousDirectoryObjectMapping')
            else:
                target = row(text(identifier), 'SignInResourceId' if namespace in ('SignInResourceId', 'ResourceId') else 'SignInServicePrincipalId')
                add(target, 'ReviewReasons', 'AmbiguousSignInIdentifierNamespace')
        for observed in summary.get('Resources', []):
            raw_id = observed.get('SignInResourceId')
            object_id = observed.get('ResourceServicePrincipalObjectId')
            candidates = set()
            targets = []
            if raw_id:
                raw = row(text(raw_id), 'SignInResourceId')
                raw_candidates = directory_by_identifier.get(raw_id, set()) | directory_by_object.get(raw_id, set())
                targets.append((raw, raw_candidates))
                fact(raw, 'ObservedSignIn', 'ObservedTargetNotTokenAudienceOrApiAccess')
                add(raw, 'ReviewReasons', 'RawResourceIdentifierIsNotAnAppIdOrTokenAudience')
                candidates |= raw_candidates
            if object_id:
                object_candidates = directory_by_object.get(guid(object_id), set())
                candidates |= object_candidates
                targets.append((row(object_id, 'ServicePrincipalObjectId'), object_candidates))
            if len(candidates) == 1:
                resolved = next(iter(candidates))
                for target, own_candidates in targets:
                    if resolved in own_candidates:
                        add(target, 'Relationships', {'Kind': 'ResolvedTargetThroughDirectory', 'AppId': resolved})
                    else:
                        add(target, 'ReviewReasons', 'FieldNotResolvedByDirectory')
                app = row(resolved)
                fact(app, 'EntityEvidence', 'SignInTargetResolvedThroughDirectory', Kind='ObservedTargetApplication')
                fact(app, 'ObservedSignIn', 'DirectoryMappedTargetNotApiAccess')
            else:
                for target, _ in targets:
                    add(target, 'ReviewReasons', 'MissingOrAmbiguousDirectoryObjectMapping')
    if not signins:
        notices.append('NoRetainedSignInCoverage')
    return coverage


def add_flow_and_api_evidence(row, flows, api_evidence, tenant, principal, notices):
    for document in flows:
        if document.get('Format') != 'TokenForgeFlowEvidence' or document.get('SchemaVersion') != 1:
            raise ValueError('Unexpected private flow evidence format.')
        for attempt in document['Attempts']:
            if not tenant or not principal or attempt.get('TenantFingerprint') != tenant or attempt.get('PrincipalFingerprint') != principal:
                notices.append('FlowContextMismatchExcluded')
                continue
            client, resource_id = guid(attempt['ClientId']), guid(attempt['ResourceId'])
            target = row(client)
            if attempt.get('Outcome') == 'Succeeded' and attempt.get('NamespaceVerification') == 'Matched' and attempt.get('RequestVerification') == 'Matched' and attempt.get('ClaimsReadable') is True:
                fact(target, 'EntityEvidence', 'MatchedClientIssuance', Kind='ClientApplication')
                fact(target, 'SuccessfulTokenIssuance', 'RetainedMatchedIssuanceNotApiAccess', ResourceAppId=resource_id,
                     Protocol=text(attempt['Protocol']), ObservedAt=text(attempt['ObservedAt']))
                row(resource_id)
    for doc in api_evidence:
        if doc.get('Format') != 'TokenForgePrivateApiAccessProofs' or doc.get('SchemaVersion') != 1:
            raise ValueError('Unexpected API proof format.')
        for proof in doc['Proofs']:
            allowed = {'TenantFingerprint', 'PrincipalFingerprint', 'ClientAppId', 'ResourceAppId', 'Audience', 'Method', 'Endpoint', 'StatusCode', 'ObservedAt', 'SourceSha256', 'ContextVerified'}
            if not allowed <= set(proof) or set(proof) - allowed - {'SourceBindings', 'FlowObservedAt'} or proof['Method'] != 'GET' or not HASH.fullmatch(proof['SourceSha256']):
                raise ValueError('Invalid retained API proof.')
            if not tenant or not principal or proof['TenantFingerprint'] != tenant or proof['PrincipalFingerprint'] != principal or proof['ContextVerified'] is not True or not isinstance(proof['StatusCode'], int) or not 200 <= proof['StatusCode'] < 300:
                notices.append('UnverifiedApiProofExcluded')
                continue
            endpoint = urlsplit(text(proof['Endpoint']))
            if endpoint.scheme != 'https' or endpoint.hostname not in ('graph.microsoft.com', 'management.azure.com') or endpoint.username or endpoint.password or endpoint.fragment or endpoint.port not in (None, 443):
                raise ValueError('API proof endpoint is outside fixed Graph/ARM GET boundary.')
            if (endpoint.hostname == 'graph.microsoft.com' and (endpoint.path != '/v1.0/me' or parse_qs(endpoint.query) not in ({}, {'$select': ['id']}))) or (endpoint.hostname == 'management.azure.com' and (endpoint.path != '/subscriptions' or set(parse_qs(endpoint.query)) != {'api-version'})):
                raise ValueError('API proof is not a supported fixed GET.')
            source_bindings = proof.get('SourceBindings', {})
            if not isinstance(source_bindings, dict) or any(not re.fullmatch('[A-Za-z][A-Za-z0-9]{0,63}', k) or not HASH.fullmatch(v) for k, v in source_bindings.items()):
                raise ValueError('Invalid API proof source bindings.')
            if source_bindings and sha(json.dumps(source_bindings, sort_keys=True, separators=(',', ':')).encode()) != proof['SourceSha256']:
                raise ValueError('API proof compound source digest does not match its bindings.')
            client, resource_id = guid(proof['ClientAppId']), guid(proof['ResourceAppId'])
            target = row(client)
            fact(target, 'EntityEvidence', 'RetainedFixedGetClient', Kind='ClientApplication')
            fact(row(resource_id), 'EntityEvidence', 'RetainedFixedGetResource', Kind='ApiResource')
            fact(target, 'VerifiedApiAccess', 'RetainedFixedGetApiProof', ResourceAppId=resource_id,
                 Audience=text(proof['Audience']) if proof['Audience'] is not None else None, Method='GET', Endpoint=text(proof['Endpoint']),
                 StatusCode=proof['StatusCode'], ObservedAt=text(proof['ObservedAt']) if proof['ObservedAt'] is not None else None,
                 FlowObservedAt=text(proof['FlowObservedAt']) if proof.get('FlowObservedAt') else None, SourceSha256=proof['SourceSha256'], SourceBindings=source_bindings)
            if proof['Audience'] is not None:
                audience = row(text(proof['Audience']), 'ObservedAudience')
                add(audience, 'Relationships', {'Kind': 'ObservedForResource', 'ResourceAppId': resource_id})


def classify(rows, public_applications):
    # Lookups join equal identifier strings across namespaces without merging their meanings.
    by_value = collections.defaultdict(list)
    for target in rows.values():
        by_value[target['Identifier']].append(target)
    queue = []
    for key, target in sorted(rows.items()):
        sibling_definitions = [x for sibling in by_value[target['Identifier']] for x in sibling['NonAppDefinitions']]
        client = any(x.get('Kind') == 'ClientApplication' for x in target['EntityEvidence'])
        resource_kind = any(x.get('Kind') == 'ApiResource' for x in target['EntityEvidence'])
        verified_owner = any(x['Evidence'] == 'VerifiedMicrosoftDirectoryOwner' for x in target['OwnershipEvidence'])
        target['TenantAdded'] = target['Namespace'] == 'AppId' and target['Identifier'] not in public_applications and any(x['Evidence'] == 'PrivateDirectoryApplication' for x in target['EntityEvidence'])
        target['MicrosoftOwnership'] = 'DirectoryVerified' if verified_owner else ('PublishedHint' if target['OwnershipEvidence'] else 'Unresolved')
        target['Kinds'] = sorted({x['Kind'] for x in target['EntityEvidence']} | {x['Kind'] for x in target['NonAppDefinitions']})
        if sibling_definitions and (target['PublicClaims'] or client or resource_kind or any(x.get('Kind') == 'Application' for x in target['EntityEvidence'])):
            target['Classification'] = 'ConflictingAppAndNonAppEvidence'
            add(target, 'ReviewReasons', 'IdentifierAlsoHasNonAppDefinition')
        elif target['NonAppDefinitions']:
            target['Classification'] = 'KnownNonAppIdentifier'
        elif verified_owner and (client or resource_kind):
            target['Classification'] = 'MicrosoftOwnedClientAndResource' if client and resource_kind else ('MicrosoftApiResource' if resource_kind else 'MicrosoftOwnedClient')
        elif verified_owner:
            target['Classification'] = 'MicrosoftOwnedApplicationRoleUnresolved'
            add(target, 'ReviewReasons', 'ClientOrResourceRoleNotEstablished')
        elif target['Namespace'] == 'ServicePrincipalObjectId':
            target['Classification'] = 'DirectoryServicePrincipalObject'
        else:
            target['Classification'] = 'Unresolved'
            add(target, 'ReviewReasons', 'InsufficientTypedIdentityOrOwnershipEvidence')
        if not verified_owner and target['PublicClaims']:
            add(target, 'ReviewReasons', 'PublicClaimsDoNotVerifyMicrosoftOwnership')
        if target['HistoricalClaims']:
            target['HistoricalClaimsRetained'] = True
        for field, values in target.items():
            if isinstance(values, list):
                target[field] = sorted(values, key=lambda x: json.dumps(x, sort_keys=True))
        if target['ReviewReasons']:
            queue.append({'Key': key, 'Classification': target['Classification'], 'Reasons': target['ReviewReasons']})
    return queue


def build(ledger, graph, inventory=None, signins=(), flows=(), definitions=(), api_evidence=(), bindings=None):
    """Pure deterministic projection. Public ledger/Graph/flows are prevalidated by the existing policies."""
    rows = {}
    tenant = inventory.get('TenantFingerprint') if inventory else None
    if inventory and (inventory.get('SchemaVersion') != 1 or not HASH.fullmatch(tenant or '') or not isinstance(inventory.get('Applications'), list)):
        raise ValueError('Invalid private tenant inventory context.')
    principal = inventory.get('PrincipalFingerprint') if inventory else None
    if principal is not None and not HASH.fullmatch(principal):
        raise ValueError('Invalid private principal context.')
    notices = []

    def row(identifier, namespace='AppId'):
        key = namespace_id(identifier, namespace)
        if key not in rows:
            rows[key] = {'Identifier': identifier, 'Namespace': namespace, 'Names': [], 'EntityEvidence': [],
                         'OwnershipEvidence': [], 'PublicClaims': [], 'HistoricalClaims': [], 'RecordProvenance': [], 'NonAppDefinitions': [],
                         'Relationships': [], 'ObservedSignIn': [], 'SuccessfulTokenIssuance': [], 'VerifiedApiAccess': [], 'ReviewReasons': []}
        return rows[key]

    add_public_claims(row, ledger, graph, definitions)
    directory_by_object, directory_by_identifier = add_directory_evidence(row, inventory)
    coverage = add_signin_evidence(row, signins, tenant, directory_by_object, directory_by_identifier, notices)
    add_flow_and_api_evidence(row, flows, api_evidence, tenant, principal, notices)
    queue = classify(rows, ledger['Applications'])
    result = {'Format': 'TokenForgeFirstPartyInventory', 'SchemaVersion': 1, 'Privacy': 'Private',
              'Bindings': bindings or {}, 'Identifiers': dict(sorted(rows.items())), 'SignInCoverage': coverage,
              'Notices': sorted(set(notices)), 'Counts': {'Identifiers': len(rows), 'ReviewQueue': len(queue),
              'Classifications': dict(sorted(collections.Counter(x['Classification'] for x in rows.values()).items())),
              'TenantAddedIdentifiers': sum(x['TenantAdded'] for x in rows.values()),
              'DirectoryVerifiedMicrosoft': sum(x['MicrosoftOwnership'] == 'DirectoryVerified' for x in rows.values()),
              'WithObservedSignIn': sum(bool(x['ObservedSignIn']) for x in rows.values()),
              'WithMatchedTokenIssuance': sum(bool(x['SuccessfulTokenIssuance']) for x in rows.values()),
              'WithVerifiedApiAccess': sum(bool(x['VerifiedApiAccess']) for x in rows.values())},
              'Limitations': ['No match is not proof of non-application identity.', 'Public claims and GUID syntax do not verify applications.',
                             'Ownership, sign-in, token issuance and API access are independent evidence axes.',
                             'Retained evidence is not fresh collection; no service principal was created.']}
    return result, {'Format': 'TokenForgeFirstPartyReviewQueue', 'SchemaVersion': 1, 'Privacy': 'Private', 'Items': queue}
