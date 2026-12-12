# TokenForge evidence retention

On the primary Paseo host, the catalog and audit archive lives at
`/srv/paseo-data/tokenforge-evidence`. Find prior bundles in the TokenForge
memory project at `evidence/index.md`. The index records the host or storage
locator, catalog and tool revisions, input provenance, and manifest digest.
Git contains the tools, synthetic fixtures, and runbook.

## Save a bundle

1. Create a private staging directory under the archive root. Use `umask 077`
   and a bundle name such as `2026-12-12-d897aae-observed-client-audit`.
2. Copy the reviewed inputs, outputs, and the instructions needed to reproduce
   them. Record which captures are public, which are approved minimized
   tenant evidence, and which are synthetic. Store the original observation
   date separately from the source publication date where both are known.
3. Write `INDEX.json` with the full catalog and tool commits, relative paths
   to the main files, and remaining evidence gaps. Generate `SHA256SUMS` from
   all regular files except the checksum file itself. Verify it from the
   bundle root before moving staging to the final name. Use a fresh bundle
   for a later run so existing references still resolve to the same bytes.
4. Replay an applicable report using the archived inputs. Add the exact
   locator and the SHA-256 of `SHA256SUMS` to `evidence/index.md` in TokenForge
   memory. Record the replay result and any verified backup location before
   closing the work. Workspace `.cache` paths are scratch space.

```bash
set -o pipefail
cd "$staging_directory" || exit 1
find . -type f ! -path './SHA256SUMS' -print0 |
    LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS || exit 1
sha256sum --check --quiet SHA256SUMS || exit 1
sha256sum SHA256SUMS
```

Keep tenant evidence and reports derived from it inside the private archive.
Use minimized records with the exact fields needed for review. Tokens,
credentials, access keys, and SAS URLs have no place in an evidence bundle
or the index. A documented TokenForge Azure container can serve as an
additional location once its access and retention are verified. Record its
container and object path in private memory and verify the uploaded bytes
against the same manifest. The local directory and memory index are the
current default.
