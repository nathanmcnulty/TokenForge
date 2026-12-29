"""Select metadata from the review audit or its pinned published catalog."""

from tokenforge_lib.metadata_claims import catalog_configuration, describe


def discovery_attributes(clients, app_ids):
    return {app: clients[app].get('Records', {}).get('Discovery///', {}).get('Attributes', {})
            for app in sorted(app_ids)}


def app_metadata(catalog, attributes, audited_fields):
    verification = catalog.verified_evidence()
    for app, attrs in attributes.items():
        fields = audited_fields.get(app)
        if fields is None:
            fields = describe(catalog_configuration(verification[app], attrs))
        yield {
            'appId': app,
            'metadataBasis': 'reviewAudit' if app in audited_fields else 'publishedCatalog',
            'metadataFields': {field: value['status'] for field, value in fields.items()},
        }, fields
