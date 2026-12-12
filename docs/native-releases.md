# Native releases

The current declared release-candidate scope is **Linux x64 offline only**. A local candidate is not a published release; its exact source, package hashes and completed checks belong in its acceptance receipt. No candidate preparation authorizes Actions, authentication, publication, a PR or a merge. Follow the packaged [operator runbook](goal6-operator-runbook.md) for installation and state lifecycle.

Versioned releases provide durable downloads beyond the one-day native CI artifacts. Each release contains the complete self-contained CLI package, its PowerShell adapters, and documentation. Extract the entire archive; some commands still need the bundled files and PowerShell 7.6+. No authentication state, passkeys, cookies, tokens, or tenant research snapshots belong in a release.

The naming table below also records historical/available build targets. Only Linux x64 is in the current candidate support set.

| Platform | Architecture | Archive |
| --- | --- | --- |
| Windows | x64 | `TokenForge-VERSION-win-x64.zip` |
| Windows | ARM64 | `TokenForge-VERSION-win-arm64.zip` |
| Linux | x64 | `TokenForge-VERSION-linux-x64.tar.gz` |
| Linux | ARM64 | `TokenForge-VERSION-linux-arm64.tar.gz` |
| macOS | Intel | `TokenForge-VERSION-osx-x64.tar.gz` |
| macOS | Apple Silicon | `TokenForge-VERSION-osx-arm64.tar.gz` |

Download from [GitHub Releases](https://github.com/nathanmcnulty/TokenForge/releases). Check the release version and source commit before installing. Unix archives preserve executable permissions. Windows uses ZIP archives. Windows and Linux support the documented OS-backed key stores; macOS currently uses passphrase storage. Native browser profile login, explicit software-passkey profile login and explicit Memory-profile software-passkey token acquisition do not require PowerShell. Passkey enrollment, implicit passkey login and some research commands still use the PowerShell adapters; see [native CLI coverage](native-cli.md).

## Checking a download

For a Linux x64 download, select the exact version and archive name. Copy the 64 hexadecimal digits for that archive from a trusted `SHA256SUMS` or `release-manifest.json`. For an offline candidate, use its independently reviewed source/package receipt. If you cannot establish the expected hash for that exact archive, stop before extracting.

Replace the example paths, `VERSION`, and `TRUSTED_EXPECTED_SHA256` before running this block. Choose a new extraction directory whose parent already exists.

```sh
(
    archive='/absolute/Downloads/TokenForge packages/TokenForge-VERSION-linux-x64.tar.gz'
    expected_archive_sha256='TRUSTED_EXPECTED_SHA256'
    package='/absolute/Downloads/TokenForge packages/TokenForge-VERSION-linux-x64'

    if ! printf '%s  %s\n' "$expected_archive_sha256" "$archive" | sha256sum --check; then
        printf 'SHA-256 verification failed for "%s". Extraction skipped.\n' "$archive" >&2
        exit 1
    fi
    mkdir -- "$package" && tar -xzf "$archive" -C "$package"
)
```

A checksum `FAILED` result for an archive that was read means its bytes differ from the trusted hash. Check that you selected the matching version, architecture, and hash. Replace the failed file at the same path with a fresh copy of that exact archive from the trusted source, keep the trusted expected hash, and rerun the entire block. After extraction succeeds, continue with the package checks in the [operator runbook](goal6-operator-runbook.md#verify-and-install-the-complete-package).

To try an offline lookup after the package checks, [copy the fictional snapshot and run the search and exact-ID examples](a1-catalog-search.md#try-the-bundled-fictional-snapshot). When setting `TF` and `snapshot`, quote each absolute path if it contains spaces.

### Interpreting an offline lookup

Both `catalog search` and `catalog get` exit 0 for zero matches and return JSON with `Count: 0`, an empty `Applications` array, and `CatalogRevision`. To check whether the snapshot is empty, run `catalog search` against the same snapshot with no filters and with `--include-non-verified`. If that count is zero, select a populated snapshot for the lookup or keep the empty result if you expected an empty snapshot. If it returns entries, check your filters, exact AppId, or partition.

Without `--trusted-manifest`, `CatalogRevision` repeats the revision supplied by the caller in lowercase. With `--trusted-manifest`, the CLI checks the requested revision and all three snapshot file hashes against the supplied manifest before returning results. Obtain that manifest independently from a trusted source. The result has the same fields in both modes, so retain the invocation or verification record if you need to distinguish them.

Missing files, invalid snapshot contents, and a wrong revision paired with a trusted manifest exit 1 with JSON on stderr and no result on stdout. Restore missing inputs, or check the file contents and hashes against the trusted manifest and use its revision. Keep the trusted manifest intact when correcting a mismatch.

For an explicitly published release that includes [GitHub build provenance](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations), verification can be performed separately with a current GitHub CLI:

```sh
gh attestation verify TokenForge-VERSION-linux-x64.tar.gz \
  --repo nathanmcnulty/TokenForge \
  --signer-workflow nathanmcnulty/TokenForge/.github/workflows/release.yml \
  --source-digest SOURCE_COMMIT --source-ref refs/heads/main
```

Inspect the verified provenance and compare its source revision with the release's documented source commit. These attestations identify the GitHub workflow and source used for packaging; they do not establish that the code has no vulnerabilities. They are separate from Windows Authenticode and macOS Developer ID signing/notarization, which are not supplied by this workflow. Historical matching-architecture reports remain dated evidence. Current Linux x64 candidate checks are synthetic/offline and do not establish live account authentication or support for other platforms.

## Maintaining releases

Hosted Actions are currently disabled at repository level to protect the runner budget. The sign-in review workflow still declares a conditional schedule. Its declaration and historical receipts do not establish current hosted execution. Do not enable or dispatch them without an explicit user instruction. Validation and packaging are Linux x64 only during this development phase; use local checks by default.

After explicit approval to use hosted compute, **Release packages** can run manually on `main`. The default `publish=false` builds, extracts, smoke-tests, and verifies the Linux x64 package without creating tags, attestations, or releases. The verifier transports only the manifest and checksums. Temporary release artifacts retain one day; published release assets remain available independently of that retention.

Use `publish=true` only for a new module version. The source must still be the exact current `main` commit after building, and both main-branch validation workflows must have succeeded for that commit, including both manual Linux gates (`test (ubuntu-latest)` and `native (ubuntu-latest, linux-x64)`). The builders require a Git checkout and Git on PATH, and use SDK 10.0.401 with locked dependencies. Both builders copy module source only from tracked files. The PowerShell module builder also selects tracked manifests and Markdown documentation; the native builder keeps explicit guide, example and operator-script lists, including the bounded status/recovery/candidate dependencies. Developer test runners and CI collection workers are not implied package contents. Untracked credentials, additional local notes and build caches are excluded. Source links, control characters and case-colliding paths fail packaging. This boundary does not sanitize tracked contents; review source and use repo secrets for CI credentials. The Linux job runs the shared core checks and launches its extracted executable; the extracted module must import too. The verifier requires exactly the explicitly selected runtime archive and matching version/source/hash receipt. The validator retains its six-runtime default for verification of historical releases; the current workflow explicitly selects Linux x64.

Only the publisher receives release-writing, attestation, and OIDC permissions. It does not receive the Nora passkey or checkpoint key. It revalidates the package set, generates and verifies provenance, creates a draft release with the assets, and publishes the draft. Existing exact version tags, releases, and drafts cause failure; the workflow never replaces an existing release or uses asset overwrite. A partial failure may leave a draft/tag for deliberate maintainer recovery. Do not rerun publication expecting it to overwrite that state. Increment the coordinated runtime/module version markers before a new version, as covered by the credential bootstrap checks.

OS signing and notarization remain future work requiring platform identities and separate validation. Building releases does not add macOS Keychain support or remove the remaining PowerShell dependencies.
