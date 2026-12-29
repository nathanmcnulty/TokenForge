# Recover the December 2026 catalog review

Use a full clone on Linux with Git, Python 3.11+ and OpenSSH's `ssh-keygen`.
The historical catalog files are already in the `discovery-data` branch.
A shallow checkout or a source ZIP alone lacks those objects.

```sh
git clone https://github.com/nathanmcnulty/TokenForge.git
cd TokenForge
python3 -IB tests/CatalogAudienceRecovery.test.py
```

After cloning, the test runs offline. It verifies the signed review, matches
each audience receipt ID to the published record, checks the original and updated
source files and stages dates in a temporary repository. It never pushes or
updates a branch. See [the replay commands](../../../docs/catalog-disagreements.md)
to reproduce the 1,323 disagreements from three earlier commits.

## What survives a host loss

- `reviewed.json` and its SSH signature contain six reviewed records for
  three published applications. `allowed-signers` is the historical public
  verification key for this replay only. Do not install it as live policy.
  The reviewed document contains digests and row references. Private job
  logs, signing keys and underlying worker readbacks are excluded.
- The three gzip files named for their sources contain the original public
  JSON bytes. The catalog's `Upstream` entries pin their SHA-256 digests.
  Their sources are [ROADtools](https://github.com/dirkjanm/ROADtools/blob/3b975e832aa543d6d1b2466a3a5be0bd9e01d304/roadtx/roadtools/roadtx/firstpartyscopes.json),
  [MicrosoftApps](https://github.com/merill/microsoft-info/blob/79f6738f9d40de112ae3d656769046ec6a76ed59/_info/MicrosoftApps.json)
  and [resources](https://github.com/f-bader/entrascopes.com/blob/5a7624739f81b83cbc5c8df41e52cbc908a28e61/resources.json).
  The fourth file preserves the [December 15 MicrosoftApps comparison](https://github.com/merill/microsoft-info/blob/376d6a147444ef2b8c100a7baee1f7ccb099cd42/_info/MicrosoftApps.json).
  Verify decompressed bytes before interpreting them.

## Expected result

The original comparison from `d897aae` to `afa726d` has six new findings.
The signed audience dates are December 18 for `877939ce` and December 19
for `e6694c91` and `e74a9aae`. Adding only those dates leaves three missing
discovery claims and 1,348 inherited findings against the original parent.
None of these applications occurs in the five source files. Leave their
claims unresolved until an attributable public source supplies them.

## December 27 source check

The [updated MicrosoftApps file](https://github.com/merill/microsoft-info/blob/5598986bcde64601d187cc6a54dc3bbbfed1e641/_info/MicrosoftApps.json)
has 4,470 distinct IDs. ROADtools and resources remained at their original
revisions. The test reuses their original bytes and verifies the new capture
against `observations-2026-12-27.json`. These files document a check at a
specific time. They do not establish that a missing application is absent
from every public source.

The correction replay checks the exact review SHA-256 for candidate
`1bd8e76cf9d9d38d63063b9995d859c2d3d55810` against `afa726d`. Only the
three audience review fields change. The correction excludes all three
unrelated discoveries. In a separate offline run, the ingestion policy
staged two and deferred the third.

## December 29 source check

The parent snapshot `1bd8e76` had 30 applications missing discovery
claims. One now has a public match. The [December 28 MicrosoftApps
revision](https://github.com/merill/microsoft-info/blob/e75753f80da663631681955d2260b226d8e72d88/_info/MicrosoftApps.json#L1580-L1585)
adds Agent365Observability (`9b975845-388f-4429-889e-eab1ef63949c`).
Its Graph row agrees with the existing verified owner. This is a later
observation and cannot establish what was known at first discovery.
The additions policy defers existing records. This correction received
separate review and approval. The other 29 gaps include all three applications
in the signed correction.

The offline test inserts the single row at zero-based index 263 in the
December 27 capture, checks the resulting file against the SHA-256 in
`observations-2026-12-29.json` and compares exact IDs. ROADtools and
resources still use the original revisions. The new file has 4,471 distinct
nonzero IDs accepted by the membership reader. All prior rows are unchanged,
so the 191 priority name disagreements persist.

### Historical name evidence

Four of the 191 IDs appear in the [April 2025 Microsoft support table](https://github.com/MicrosoftDocs/SupportArticles-docs/blob/804a78bc0ec4c48f3adf2889f62aadcac3ca4ce2/support/entra/entra-id/governance/verify-first-party-apps-sign-in.md#L102-L223).
The [current article](https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/governance/verify-first-party-apps-sign-in)
omits that table. These historical names help explain differences but do
not establish a current preferred label.

| AppId | Historical name | Exact match in retained sources |
|---|---|---|
| `3090ab82-f1c1-4cdf-af2c-5d7a6f3e2cc7` | Microsoft Defender for Cloud Apps | Neither |
| `6253bca8-faf2-4587-8f2f-b056d80998a7` | Microsoft Edge Insider Addons Prod | MicrosoftApps |
| `7ab7862c-4c57-491e-8a45-d52a7e023983` | App Service | resources |
| `944f0bd1-117b-4b1c-af26-804ed95e767e` | Media Analysis and Transformation Service | resources |

### Published Agent365Observability correction

The recovery test also stages a proposal in a disposable Git repository.
The published commit records the Graph observation at the December 29 check time, preserves
the November discovery as a previous version and leaves ownership, grants,
audience, verification evidence and the other 5,503 applications unchanged.
The resource flag is the Graph projection's default, not an independent
resource assessment.

The correction uses the exact MicrosoftApps revision in the source URL.
The rolling URL would associate the claim with a November snapshot that
lacked this ID. The quality report counts this ID under MicrosoftApps in
`claimUrlIdsByRevision`. The November baseline count stays unchanged. The pending EntraDocs
additions index cannot represent this verified Graph observation.

| Review item | Value |
|---|---|
| Published parent | `1bd8e76cf9d9d38d63063b9995d859c2d3d55810` |
| Published correction | `c11f2015933933a129e38f4a63f1f7e622ef6c7d` |
| Review SHA-256 | `62641bd73eefe450ca4d743b71596c93490bb9d4c7dc2a7275b1542aa7c73101` |

The December 29 comparison removes only this application's missing source
claim. No new blockers appear. Strict checks still report 1,318 contradictions,
29 missing provenance findings and three missing dates. The fetched public
commit reproduced the approved review bytes. This replay grants no
exceptions or publication approval.
