# Issue #151 tenant-first review of the first nine AppIDs

On November 29, 2026, the review checked the nine [issue #151](https://github.com/nathanmcnulty/TokenForge/issues/151) candidates reported by both sign-in and provisioning. It looked up each exact AppID in the lab directory and attempted service-principal creation when the lookup returned HTTP 404.

One AppID was confirmed as a managed identity by the directory. The other eight had managed-identity sign-in events with no application owner, leaving their Microsoft ownership unresolved.

| AppID | Directory lookup | Creation | Outcome |
| --- | --- | --- | --- |
| `0016caef-2ec6-45cb-9731-80a22f0f7d6a` | 404 | 400 `Request_BadRequest` | Ownership unresolved. 2 managed-identity sign-in events with no application owner. |
| `387f3a10-0631-4416-9990-c4781b046ee8` | 404 | 400 `Request_BadRequest` | Ownership unresolved. 2 managed-identity sign-in events with no application owner. |
| `1175440b-1833-4bc1-8575-613daa933573` | 404 | 400 `Request_BadRequest` | Ownership unresolved. 1 managed-identity sign-in event with no application owner. |
| `34086b74-6489-4957-8d31-95d8ed3e499a` | 404 | 400 `Request_BadRequest` | Ownership unresolved. 1 managed-identity sign-in event with no application owner. |
| `551ef41c-bbf4-41b8-95dc-48c692612d54` | 404 | 400 `Request_BadRequest` | Ownership unresolved. 1 managed-identity sign-in event with no application owner. |
| `5d63d4b3-e45a-409a-9620-6aa790829535` | 200 | Already present | Directory confirmed `ManagedIdentity`. |
| `6be1586a-bd91-45bc-b920-d9019ad877e7` | 404 | 400 `Request_BadRequest` | Ownership unresolved. 1 managed-identity sign-in event with no application owner. |
| `8a66721c-e302-4c8d-9175-b797ae8ba5ee` | 404 | 400 `Request_BadRequest` | Ownership unresolved. 1 managed-identity sign-in event with no application owner. |
| `c5eb640a-802e-4ff8-b9ac-827dc37ac1ff` | 404 | 400 `Request_BadRequest` | Ownership unresolved. 1 managed-identity sign-in event with no application owner. |

The sign-in follow-up covered four event categories over the preceding 29 days for the eight unresolved IDs. The pinned ROADtools, MicrosoftApps, and EntraScopes captures and the Microsoft Learn first-party references yielded zero exact matches for the batch.

Zero AppIDs qualified for verified catalog publication. The Linux CLI returned zero verified matches for the nine IDs and found the previously published AAD Applications ARM RP entry as a positive control.
