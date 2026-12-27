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
