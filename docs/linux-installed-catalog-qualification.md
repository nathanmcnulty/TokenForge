# Linux x64 installed catalog qualification

## 2026-12-30 installed checks for `8e888bfc837ff3f60469ff4b75e3b036ca12097f`

This unsigned Linux x64 candidate includes the [two-page catalog search
walkthrough](getting-started.md#find-the-right-id-and-inspect-its-evidence).
For rollback we used the December 29 candidate set built from
`c3945bf82c03b8ef687f67791ebb054f8908d5ff`. Both native builds report
0.48.0. Use the source revision and SHA-256 to select the right archive.

| Candidate file | SHA-256 |
| --- | --- |
| `TokenForge-0.48.0-linux-x64.tar.gz` | `39d93ba8edf0e104ffc6e008a3d530e496d85f2453e56dd9d9a79f5a8f21e505` |
| `TokenForge-0.48.0.zip` | `9f20a46b3121478ee93be669ecd075ea53d5d4616102f8404ee90921358025fa` |
| `tokenforge_catalog-0.1.0-py3-none-any.whl` | `3fd5eb780ac774130184833840cf5b5be390f448f8dfe6972ee14b38053f48f9` |
| `TokenForge.Catalog.0.0.0-local.nupkg` | `ff9b2ebe4928baadc0013372035fba783730c2d9f356630e0f231f08348fcf7b` |

The CLI, stdio MCP server, PowerShell ZIP, Python wheel and NuGet consumer
passed caller-labelled, trusted and tamper-refusal checks. All 12 rehearsal
steps passed. OfflineCatalog passed 53 tests and ReleaseReadiness passed 103
with no failures or skips. Activation, upgrade and rollback used the same
manifest. Rollback restored the baseline executable digest. The driver
rechecked both tools and all eight archives.

The extracted package passed 15 bootstrap and SQLite tests, 33 synthetic
operator checks and the packaged walkthrough. At public catalog revision
`ec3d72d75241c69bb9ca46528b32a1e7fd2a0b62`, the verified partition held
2,066 of 5,500 applications. With 25 rows per page, pages 1, 2, 83 and 84 returned 25, 25,
16 and 0 rows. Table IDs matched the unpaged list and numbered compact
JSON matched offset JSON byte for byte. The archived executable repeated
these results after storage verification.

The first supplemental NuGet comparison stopped because its test directory
lacked the extracted CLI. After extracting the same archive and confirming
the executable matched the build byte for byte, we reran the comparison
with a fresh fixture. CLI parity and tamper refusal both passed. This
setup error occurred outside the 12-step rehearsal.

For replay, use `docs/linux-release-qualification.md` at the candidate
commit and bundle `2026-12-30-8e888bf-linux-release`. The SDK, PowerShell,
Pester and Python versions and the driver and helper digests match the
December 29 entry.

| Evidence file | SHA-256 |
| --- | --- |
| `readiness.json` | `8879000b054a12815c952398ee6375bb097366bb186c6b63ed403df6dadebd27` |
| `SHA256SUMS` | `8c2e90e8791f8128ff5fb5b14bdede663515c20398023df4ef419e9a330fe7f2` |

This covers local side-by-side installs only. In-place upgrades, live
accounts, other platforms, hosted checks, signing and publication remain
outside this rehearsal.

## 2026-12-29 installed checks for `c3945bf82c03b8ef687f67791ebb054f8908d5ff`

The offline rehearsal compared these unsigned Linux x64 files with the baseline at
`1a70b0bf195a26f50ab180e45feca7e51dab4d4c`.
Both report version 0.48.0. Use the full source commit and digests to
distinguish them.

| Candidate file | SHA-256 |
| --- | --- |
| `TokenForge-0.48.0-linux-x64.tar.gz` | `f3975e7cbb88b44143b5382a5205d847eda514c957c7ca71fb0e43fc6bc8159d` |
| `TokenForge-0.48.0.zip` | `1c03989b29ca07ca205f8cfe1382badfeedabb24076a4d641f6cd3bacaf72401` |
| `tokenforge_catalog-0.1.0-py3-none-any.whl` | `d0979ea7d6f4f72958d2076e5fd16ce1d830432784b45483715d66d221164dc9` |
| `TokenForge.Catalog.0.0.0-local.nupkg` | `fbc7919f2f909921b9465a831b482684bc890e00c94c2805c48696532d387bad` |

| Baseline file | SHA-256 |
| --- | --- |
| `TokenForge-0.48.0-linux-x64.tar.gz` | `aa2bd4b0a7871c16a61079f3400ec00c55a5412c36e9ae2166cb7c1aab9c4608` |
| `TokenForge-0.48.0.zip` | `b78baf02720a9e2cd79af02183604993418973cd600ea66c3b44cf3533a97dae` |
| `tokenforge_catalog-0.1.0-py3-none-any.whl` | `543cabe84ea5f675ba788f41b07f1c8b3579c50d256d30d0adac6f08e7e0db2b` |
| `TokenForge.Catalog.0.0.0-local.nupkg` | `f4f2a47abb82d0b5ba1664ffbf4f884bf3e3bee78dcab8b38d455b9ef65818c3` |

For offline review, open `docs/linux-release-qualification.md` in a checkout
at driver commit `ca5d7b2bee7c995a5375cb5990feedf52e77ee6b`.
The retained bundle is `2026-12-29-c3945bf-linux-release`.

| Rehearsal input or output | SHA-256 |
| --- | --- |
| `scripts/Invoke-TokenForgeLinuxQualification.py` | `596ec2cca9fe241f14b5153939612270c21a2c0ff0f293f2288bbc48382cdffe` |
| `tests/LinuxReleaseInstall.py` | `b9c85a85f9dce5c017546bdf484446904969c7cf2d9357709ebd58e9d1731fe5` |
| `readiness-indexed.json` | `784f77732a0450a33bdf6a3d68f15b33fff525bb361811f7b2cd4952a17a099a` |

The first run failed both package staging tests because the Git export
lacked an index. Driver `ca5d7b2` indexed the pristine exports and repeated
the rehearsal with the same files. All 12 checks passed, including
53 OfflineCatalog and 103 ReleaseReadiness tests with no failures or skips.
Rollback restored the original executable digest. All three activations
used the same snapshot manifest. Both tools and all eight archives passed
the final integrity check.

The CLI, stdio MCP server, PowerShell ZIP, installed wheel and local NuGet
consumer passed caller-labelled, trusted and tamper-refusal cases.
Separate probes covered recovery from a mismatched revision, filtered
pagination, a grant-only batch and refusal of altered private-audit bytes.
The pinned public replay returned 2,066 verified applications out of 5,500.

The build used SDK 10.0.401 with the retained Linux lock projection,
PowerShell 7.6.7, Pester 6.2.0 and Python 3.13.5. The native suite passed
1,351 checks. The extracted package passed 15 bootstrap and SQLite checks
and 33 synthetic operator checks. This qualification covers side-by-side
local installs only. It leaves in-place upgrades, live accounts, other
platforms, hosted checks, signing and publication unverified.

## 2026-12-27 installed checks for `0c438591340332abe23592b1c8497d0ce27ebcc9`

The same four local Linux x64 artifacts were used for the installed
catalog harness and the follow-up operator checks. The native and module
build used the integration tree, identical to the merged tree at this pin.
The wheel and NuGet package used the merged checkout. The updated scope
schema and its validation harness were tested separately against this set.

| Retained file | SHA-256 |
| --- | --- |
| `TokenForge-0.48.0.zip` | `13d9842eea0d97a860f4f986c68c7d615f6eec28a58353574de687ac1c05d2dd` |
| `TokenForge-linux-x64.tar.gz` | `2e6c138f868373b8de88c4218d89b4b8b93c7207772a2b5d15abd14bfa31a0d7` |
| `TokenForge.Catalog.0.0.0-local.nupkg` | `606416fc7ff1828db370c0406bb346db6e40223eb0b1c017db863d358f784216` |
| `tokenforge_catalog-0.1.0-py3-none-any.whl` | `8446e881e75bbe2ade10237c049d34b3e098bb248ea8141f2402614b2e2d805e` |

- The CLI, stdio MCP, PowerShell ZIP, installed Python wheel and local-feed
  NuGet consumer passed caller-labelled and manifest-verified lookups and
  refused tampered snapshots. Starting from an empty directory, the CLI
  rejected a mismatched revision, accepted the corrected pin and returned
  the same verified evidence summary as the other four interfaces.
- CLI and MCP agreed on filtered pages across projection and page-size
  changes and cache eviction. The installed bindings also handled a synthetic
  grant-only batch. The .NET consumer matched the CLI for a hit, a miss
  and a repeated pair. Both .NET private-audit APIs refused changed bytes.
- PowerShell 7.6.6 and 7.6.7 ran the scope evidence suite. Its offline
  schema check bundles the adjacent catalog schema in memory. A negative
  case checks that the nested revision is still validated. When either
  grant scope list is unknown, both change lists must be null. With both
  lists known, the native loader also checks the actual differences.

These are local functional results. Live authentication, publication
and other platforms remain outside this qualification.

## 2026-12-12 qualification at `0da2a80ca4c93ff834f840150d579622f981bd6d`

Linux x64 qualification after #355 used .NET SDK 10.0.401 and runtime
10.0.12, TokenForge 0.48.0, PowerShell 7.6.6 and Python 3.13.5. Build and
verification ran in isolated network namespaces using the retained SDK,
locked NuGet feed, and Python wheel toolchain. The Git source export and
checkout were verified against the pinned commit and tree
`d185b62c26e0fd0021cce301989d10db5fc85881`. The native compile completed
once. Packaging resumed from that binary after adding the Git index
required by the packaging helper.

| Retained file | SHA-256 |
| --- | --- |
| `TokenForge-0.48.0.zip` | `5a8cbff6faef11a661eef794fc92dcd7b62e54a5939347944dde3fb5799a6f7e` |
| `TokenForge-0.48.0.zip.sha256` | `512decb9c6cd826c39a77ee6f2941dcd7dc62b3d817f1a59bff103fa9dbc2058` |
| `TokenForge-linux-x64.tar.gz` | `77e01b493769aadd95d37ad639388f87b7b9ed1610e26d3695ad9b641099713f` |
| `TokenForge.Catalog.0.0.0-local.nupkg` | `99e912a72a9073a6aefd9094dad3aead524afa5a773150d6a71902eca6fb8232` |
| `tokenforge_catalog-0.1.0-py3-none-any.whl` | `86fdb79cd4db0683c74a445684ebeeb4c5aeaecd47c75cdc71dbdd2ba2d9aba7` |

- `installed.log` records caller-labelled and manifest-verified catalog
  searches and exact application lookups, plus tampered snapshot refusal,
  through the native CLI, stdio MCP, PowerShell ZIP, installed Python wheel
  and local-feed NuGet consumer.
- `pagination.log` and `scope.log` record CLI/MCP pagination, compact and
  legacy payloads, projection bounds, and synthetic public and private
  exact-pair evidence. Scope batch checks cover order, repeated pairs,
  protocol modes, trust and tamper refusal.
- `nuget-scope.log` records a separate local-feed consumer calling
  `LoadVerifiedPrivateScopeAudit` and `LookupScopeEvidenceBatch` with a
  synthetic v3 manifest. Singles and batch summaries matched the installed
  CLI for a hit, a miss and a duplicate pair. Both methods refused a
  tampered audit. The consumer's Catalog DLL matched the NuGet payload.
  Grant-only scope coverage for PowerShell and Python is tracked separately.

The private bundle is `2026-12-12-0da2a80-installed-linux-x64`. Its
`SHA256SUMS` has SHA-256
`640bb8cb2a21b4a627248a58d4deab15f51900b9f648d676e633dddbebb83de8`.
All 50 entries verified after retention. The four package digests agree
with the harness header and the PowerShell ZIP matches its checksum sidecar.

## 2026-12-12 offline release candidate at `639bf42280627ef9a48a01d8dc40f6a790d2edd1`

Local Linux x64 qualification used the pinned .NET SDK 10.0.401 and runtime
10.0.12, TokenForge 0.48.0, PowerShell 7.6.6 and Python 3.13.5. The build
and installed checks ran offline in a network namespace. The local build
used the retained locked NuGet feed and Python wheel toolchain.

| Retained file | SHA-256 |
| --- | --- |
| `TokenForge-0.48.0.zip` | `adc804db2c811f9d812f4fec39ee853a81edde8adb96869bdcffe0c95fc5b5e2` |
| `TokenForge-0.48.0.zip.sha256` | `532b6fbf56d7dd21ee125ff421e0e799b4c8fd2f77e70b4402ed443cf931eb21` |
| `TokenForge-linux-x64.tar.gz` | `db343e07ac7b193765f4dbc80b8921d7760a05cdcb0556c791b84fb8284946ec` |
| `TokenForge.Catalog.0.0.0-local.nupkg` | `2242405ba6fc87b50e82e43408f76dc1f235fb0856fa7bb0384f836528c358eb` |
| `tokenforge_catalog-0.1.0-py3-none-any.whl` | `ad80fc918ee27024716750ed4943499018df546dd9bc303ddcc5ecfcba0bfdc2` |

- `installed.log` records caller-labelled and manifest-verified queries and
  tamper refusal across the native CLI, stdio MCP, extracted PowerShell ZIP,
  installed Python wheel and local-feed NuGet consumer.
- `operator.log` records the packaged fictional walkthrough from an empty
  directory, revision mismatch recovery, exact evidence-summary parity
  across all five installed interfaces, and public/private scope evidence
  and pagination through the extracted CLI and MCP. The private-audit check
  used a synthetic consent record with separate permission and token evidence.
- The pinned catalog comparison reproduced the 2,067 verified ID, 256 client,
  276 pair and 478 observation denominators. The approved lab data yielded
  20 dated readbacks and two value conflicts. The comparison and review queue
  reproduced byte for byte. The retained lab data and queue are indexed in
  private TokenForge memory.

The artifact and log directory is `2026-12-12-offline-finish.639bf42.yvPDa6`. The candidate
uses the exact source above. This receipt records its results. Release
publication and live authentication qualification have separate gates.

## 2026-12-11 qualification at `c8f9d59de7b023f2415dae6154ce2ba12973ab23`

The installed harness ran as `python3 -I tests/InstalledCatalog.test.py` with
the full source revision and the four artifacts below. The recorded versions
were TokenForge 0.48.0, PowerShell 7.6.6, Python 3.13.5, .NET SDK 10.0.401
and runtime 10.0.12.

| Retained file | SHA-256 |
| --- | --- |
| `TokenForge-0.48.0.zip` | `cc9fd1100682bba0c178e76cde53a4b8d76819f4824e61daa9b86d776f0317d9` |
| `TokenForge-0.48.0.zip.sha256` | `ab9cc63206170b2948a2bbdf791df6e01f45cf13de2a863242462649854c9adc` |
| `TokenForge-linux-x64.tar.gz` | `e0aaeff51c88a25fa97d00f12ae4186d65d94bb61ee9e1bd6bdcafeb1be5cfcb` |
| `TokenForge.Catalog.0.0.0-local.nupkg` | `10a13e89a2dd3cc70a89fc5be7d3c689ecec4fc04cd7222a60e900d9b29424cc` |
| `tokenforge_catalog-0.1.0-py3-none-any.whl` | `6425c8594ed5851b73b2ded4fc0c3fa94ad80e812ed17045f68c029cd02f587c` |

- **`installed.log`** records PASS for caller-labelled queries, trusted-manifest
  queries and tampered-snapshot refusal on native CLI, stdio MCP, the extracted
  PowerShell module, the installed Python wheel and the local-feed NuGet consumer.
- **`current-features.log`** records the installed Python smoke (seven searches,
  four lookups and five failure cases), extracted PowerShell search, lookup and
  terminating errors, CLI/MCP evidence and pagination parity, compact and legacy
  output, argument validation, page projection bounds, and pinned public scope
  evidence checks through CLI and MCP.
- **`mcp-protocol.log`** records synthetic MCP error codes, ID correlation,
  notification silence, recovery and legacy payloads, plus opt-in batch order,
  evidence parity, limits and protocol modes.

The local retention directory is `linux-installed-c8f9d59.sLNbGW`. Read-only
`sha256sum -c ../artifact-SHA256SUMS` from its `artifacts/` directory verified
all five manifest entries. The ZIP also matched its checksum sidecar. The four
package digests agree with the installed harness header. The receipt reuses
those successful checks and covers Linux x64 offline behavior at the pinned
revision. Real provider and live tenant qualification remain separate open work.

## Pack the local unsigned Catalog NuGet package

From the repository root, use the SDK pinned by `global.json` and a NuGet
configuration that points only to your prepared local feed.

```bash
dotnet pack native/TokenForge.Catalog/TokenForge.Catalog.csproj -c Release \
  --output "$artifact_dir" --configfile "$local_nuget_config" \
  -p:RestoreLockedMode=true -p:NuGetAudit=false -p:PackageVersion=0.0.0-local
```

The explicit `0.0.0-local` package version selects a fixed ZIP timestamp
(2000-01-01 UTC) at pack time. Identical pack inputs, including the DLL and
NuGet metadata, produce the same unsigned archive with the pinned SDK. To
reproduce a pack, keep the source context fixed. A Git checkout can contribute
a repository commit to the nuspec that a Git export omits.

## 2026-12-01 recovery at `ce096c9bce041c70b9b4c12bccc013d899f72f60`

The four candidates were built in a fresh detached checkout at tree
`6b5b5bb46eadb2d040f6932b30d2e54c289541a8`. Its Git source tar had SHA-256
`6911586ccd1c8d56f4b4ac1c80e5cdfef5c03251413ee81ae10ac15cc1678051`.
Compared with the earlier qualification below, the Python tree
(`20ab983b90acb150af37168f54103c21638170c3`), installed harness and SDK pin
were identical. The Catalog project, module builder and packaged docs
changed. The earlier scratch directories were unavailable.

The fresh Microsoft Linux x64 SDK 10.0.401 archive matched the recorded
SHA-512 in the earlier staging section. The SDK's NuGet archive reader
computed content hashes from the eight reacquired archives and matched
them against the `net10.0` and `net10.0/linux-x64` locks. Both official
10.0.12 Linux x64 runtime-pack archives matched the
[M4 SHA-256 pins](m4-linux-x64-reproduction.md#build-and-comparison-commands).
The build used a local-only NuGet feed and temporary Linux x64 lock
projections. The standalone pack used its original RID-neutral lock and
the unsigned `0.0.0-local` version.

The Python wheel was built from the pinned source using Debian's
venv-seeded pip 25.1.1 with both build isolation and the index disabled.
The build environment used the versions in the retained hash-pinned
requirements file. The three saved official PyPI wheels matched its hashes. PyPI records wheel 0.46.1 as yanked for CI failures
with older setuptools pins. The explicitly pinned pair built successfully.

| Build tool | PyPI wheel SHA-256 |
| --- | --- |
| setuptools 78.1.1 | `c3a9c4211ff4c309edb8b8c4f1cbfa7ae324c4ba9f91ff254e3d305b9fd54561` |
| wheel 0.46.1 | `f796f65d72750ccde090663e466d0ca37cd72b62870f7520b96d34cdc07d86d8` |
| packaging 25.0 (satisfies wheel's `packaging>=24.0`) | `29572ef2b1f17581046b3a2227d5c611fb25ec70ca1ba8554b24b0e69331a484` |

| Candidate or payload | SHA-256 |
| --- | --- |
| `TokenForge-linux-x64.tar.gz` | `bf0f9a009d3775886bb27a1e061d39891206008a3551f2f8c2461819f9399c68` |
| `TokenForge-0.48.0.zip` | `63b8d8f6e3f22626081667dd5f84ea29f59f04d10655c5949dbb8aa63a87519f` |
| `tokenforge_catalog-0.1.0-py3-none-any.whl` | `f5a7066929b006723cf1ea94e1e6cdf670a55f79478eefbcb762868e3bdb6b59` |
| `TokenForge.Catalog.0.0.0-local.nupkg` | `b7c8ea5e4c022b5a74d58810a224c09e58ad989eebfd3047f49f92ff1ef40db9` |
| `tokenforge` in the native archive | `de27fc47d713a643c6246d4e2bff6f7880191289c4c3e1aeb82ece76650fb68e` |
| `TokenForge.Credentials.dll` in both packages | `623bdf0dd8c807c494f0f5f019a2950f3dea6bb940e00c23af64de615d3dd2fc` |
| `TokenForge.Catalog.dll` in the NuGet package | `92b4acfa93adcb83e2af9c853535cb69e1f629c80d97d90a2b32361b8d6172f8` |
| `tokenforge_catalog.py` in the wheel | `db63541c721f55cb14c16e18a5c7dffa59e01c9caaad74dab157f115b62861ee` |

All four archive hashes differ from the earlier qualification. The wheel's
Python module and 208 tracked docs, module and manifest files checked by the payload
script matched their pinned Git blobs byte for byte. The two packaged credentials DLLs matched each
other, and the NuGet catalog DLL matched the standalone build output.
All five NuGet entries had the expected 2000-01-01 timestamp.

The build and a single `python3 -I tests/InstalledCatalog.test.py` run
used fresh directories on Debian 13.8 x64. The saved environment values
are consistent with the retained `unshare -Urn` wrapper. The logs do not
record its invocation. The harness exited 0 for caller-labelled
queries, trusted queries and tampered-snapshot refusal across the native
CLI, stdio MCP, PowerShell ZIP, installed Python wheel and local-feed
NuGet consumer. It observed TokenForge 0.48.0, PowerShell 7.6.6, Python
3.13.5 and .NET 10.0.12. This establishes synthetic offline behavior for
the four hashed candidates.

The tested ZIP contains the documentation from the pinned source revision.
The receipt was added after the build and harness run. Source, inputs,
artifacts, payload manifests and logs are retained in a private
local directory outside the managed worktree.

## 2026-12-01 qualification at `c0d761a3dbfe3fc3a24e6102f897f6a1bbdb51ec`

The installed harness passed caller-labelled and trusted queries and tampered-snapshot refusal across the native CLI, stdio MCP, PowerShell ZIP, installed Python wheel and local-feed NuGet consumer. The harness installed the wheel with the index disabled, restored the consumer into an empty package cache and verified that query processes left their working directory empty. It checked seven searches and four lookups per successful mode, MCP tool discovery and pagination, and refusal with no result after a snapshot hash mismatch.

The native archive, module ZIP and NuGet package were built from an exact export of main at `c0d761a3dbfe3fc3a24e6102f897f6a1bbdb51ec` (tree `8bf506642cd980d2c6a673ce7af8f1c428c0708c`). Relative to the original candidate base `6c8f753570d9c0cd0448069a94809d90243b9503`, #233 changed only `docs/goals/01-trustworthy-bounded-collector.md` and #234 changed only `docs/signin-review-provisioning-plan.md`. The ZIP includes these Markdown files and was built from current main. The `python/` tree was identical at both revisions (`20ab983b90acb150af37168f54103c21638170c3`), so the harness reused the verified wheel from the original base.

| Artifact | SHA-256 |
| --- | --- |
| `TokenForge-linux-x64.tar.gz` | `73d52bfb7b45a8866dc5c07a761cc10024c56018197092615e7921b7b32f04a7` |
| `TokenForge-0.48.0.zip` | `6469a51cd9062e7fbb97dd760826370056db5b67056add5aa7b9d9286c447c77` |
| `tokenforge_catalog-0.1.0-py3-none-any.whl` | `be91586194a46d33a8bf26aa811fb15e00e8e3823971e812825b125df74378db` |
| `TokenForge.Catalog.0.0.0-local.nupkg` | `373741ba317ee6f06aa2b02730b61b05ade058ea25d500ba4658c993f75e58fc` |
| `tokenforge` executable inside the archive | `230054c73d3bb6888381bbb6658a2716bd7435c732db06aa34869841cc035e83` |
| Retained `tokenforge_catalog-0.1.0.tar.gz` | `225895b00efab928f0e1ec9b7f51e6214a017af1c460fdfa02e4505adbd7d59f` |

On Debian 13 x64 the executable reported TokenForge 0.48.0. The harness used PowerShell 7.6.6, Python 3.13.5 and .NET SDK 10.0.401 with runtime 10.0.12. It checked result and trusted manifest schema 1, snapshot schemas 2/1/1, and MCP protocol 2025-11-25.

### Staging and build

The [official Linux x64 SDK archive](https://builds.dotnet.microsoft.com/dotnet/Sdk/10.0.401/dotnet-sdk-10.0.401-linux-x64.tar.gz) was checked with `sha512sum -c` before extraction into `/tmp/tf-dec01.d0snak/sdk`. Its [Microsoft release metadata](https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/10.0/releases.json) lists SHA-512 `51c8b999af9e8dd9998c9edc5944e19a90788862068acd38694e098889054ce8c23d4f0c5cccfa16bf187d044562359e5ee69a9f8ad0bbe913ba90311fbce25b`.

The local-only feed contained the eight packages from the `net10.0` and `net10.0/linux-x64` lock projections and the SDK-selected `Microsoft.NETCore.App.Runtime.linux-x64` and `Microsoft.AspNetCore.App.Runtime.linux-x64` packs, both 10.0.12. All came from the official NuGet v3 flat container. The SDK's NuGet archive reader matched all eight locked content hashes, including the staged `System.Memory` 4.5.3 archive that the CLI asset graph pruned. The initial offline restore stopped before compilation with NU1101 for the absent ASP.NET Core pack. With that pack staged, the serial build completed using the standard builders, the Linux-only temporary lock projections and locked mode. The standalone NuGet pack used the original RID-neutral lock.

### Verification

With the staged SDK on `PATH`, an isolated `DOTNET_CLI_HOME` and bundle extraction directory, and `NuGetAudit=false`, the existing worktree ran:

```bash
q=/tmp/tf-dec01.d0snak
python3 -I tests/InstalledCatalog.test.py \
  --source-revision c0d761a3dbfe3fc3a24e6102f897f6a1bbdb51ec \
  --native-archive "$q/artifacts/TokenForge-linux-x64.tar.gz" \
  --module-zip "$q/artifacts/TokenForge-0.48.0.zip" \
  --wheel "$q/artifacts/tokenforge_catalog-0.1.0-py3-none-any.whl" \
  --nupkg "$q/artifacts/TokenForge.Catalog.0.0.0-local.nupkg"
```

The harness exited 0. The exact build invocation, harness subprocesses and package digests are retained under `/tmp/tf-dec01.d0snak` in `build.sh`, `linux-build.log`, `installed-linux.log`, `feed-SHA256SUMS`, `locked-content-hashes.log` and `qualification-SHA256SUMS`.

The earlier Python-only qualification at `6c8f753` passed two result-parser tests each against the source, the direct wheel and the wheel rebuilt offline from the sdist. The rebuilt wheel matched the direct wheel by SHA-256. This run rechecked all three retained artifact hashes and reused those results. Coverage is synthetic and offline on Linux x64.

### Independent Linux x64 reproduction of #235

A fresh Git export of the pinned commit matched the retained source tar byte for byte. The SDK archive matched the SHA-512 above and was freshly extracted. The ten feed archive SHA-256s matched the retained manifest; the eight NuGet content hashes separately matched the source locks, and the two runtime pack SHA-256s matched the [M4 pins](m4-linux-x64-reproduction.md). The SDK selected both packs at 10.0.12. The standard builders ran once in a network-isolated namespace on Debian 13.8 x64 with fresh build and restore directories, Linux-only lock projections, and locked restore. The standalone NuGet pack used the original RID-neutral lock.

| Artifact | Independent SHA-256 | Comparison with #235 |
| --- | --- | --- |
| `TokenForge-linux-x64.tar.gz` | `6f4afd8195aeff9e102f3f290438a69d005661c0f8f3ad138213da5ea06198f8` | All 176 file digests and all 187 entries' paths, order, types and modes matched. Substituting 13 tar mtimes and their header checksums and recompressing with `gzip -n` reproduced the retained archive exactly. |
| `tokenforge` | `230054c73d3bb6888381bbb6658a2716bd7435c732db06aa34869841cc035e83` | Byte-identical. |
| `TokenForge-0.48.0.zip` | `620875c5bd940bc1223599c27c81b982a2b7fe0270ff0494b3dc57c0edcced80` | All 279 entries matched by name, order and uncompressed bytes. Substituting the DOS timestamps for the module `lib/` directory and the credentials DLL in the local and central headers reproduced the retained ZIP exactly. |
| `TokenForge.Catalog.0.0.0-local.nupkg` | `958e25ef570c5dd7e25be962dda88b7e35ed525341fe36f43dbe457b8a84278e` | Same five members and order, with fresh ZIP timestamps. The four packaging metadata members matched byte for byte; the DLL did not. |
| `tokenforge_catalog-0.1.0-py3-none-any.whl` | `be91586194a46d33a8bf26aa811fb15e00e8e3823971e812825b125df74378db` | Reused, not rebuilt. The `python/` tree was unchanged, and the retained direct and offline sdist-built wheels matched byte for byte. The retained sdist also matched its recorded hash. |

The NuGet DLL SHA-256 changed from `5115b63affa582053081d220a939f56ae723b313b2bfae4326603e34e2eec571` to `ad59e6e7d349253323c34377248dab1fb6b335cdaa9a277a7884451a1ed8b48f`. The pack embeds an absolute PDB path; both DLLs pointed to their respective build roots, and their CodeView IDs and checksums matched their respective PDBs. The four PDB document paths differed by build-root prefix but had identical source checksums. IL, static field data and native resources matched, and managed metadata matched after excluding the module ID and the relocated static field address. This is evidence of build-path-dependent debug metadata and PE layout, not byte-identical NuGet output.

The installed harness above ran once against the three rebuilt packages and the verified retained wheel. It exited 0 for caller-labelled queries, trusted queries and tampered-snapshot refusal on all five interfaces. This covers synthetic offline behavior with the retained toolchain and feed, not independent toolchain provisioning, other platforms, publication or live behavior.

## Historical receipt at `6c3ddf1169003f68012654e3f0641cdd72e4657b`

This local receipt covers #217 and the installed catalog behavior from #212, #213, #214 and #216. All four artifacts came from `6c3ddf1169003f68012654e3f0641cdd72e4657b`, the verified main revision that includes trusted manifest support. The verification checkout is the #217 commit containing this receipt and its test harness. The module ZIP was built before this receipt existed. The following hashes identify the artifacts actually exercised.

| Candidate | SHA-256 |
| --- | --- |
| `TokenForge-linux-x64.tar.gz` | `b542770c624d45759dff1470e7cb731b1dcd7fbcf1ae09b4ed1f98c1d7b74a94` |
| `TokenForge-0.48.0.zip` | `161ef487b108ad96ab585397dbb53dae6353ceed23135b41b2ef5c6f8db35b87` |
| `tokenforge_catalog-0.1.0-py3-none-any.whl` | `f683798aca96a3c1e478f9de0a8512ecf5a0246177eb6307199abfcc2b9c6e13` |
| `TokenForge.Catalog.0.0.0-local.nupkg` | `8f7c5181629f1b221de796d155bd69bddffba7521fda4e3976b6b471c94275b3` |

The extracted executable reported TokenForge 0.48.0 and had SHA-256 `76ccf1f0cb85dff8d3a5bc1818a6d9615df6524d91f78e95985fe46d1fddb7fc`. The build used .NET SDK 10.0.401 and the Linux x64 self-contained runtime pack 10.0.12. PowerShell was 7.6.6 on .NET 10.0.12, Pester was 6.2.0, Python was 3.13.5, and the NuGet consumer targeted `net10.0` and ran on .NET 10.0.12. The wheel build used setuptools 78.1.1 and wheel 0.46.1. The observed result schema was 1, the trusted manifest schema was 1, the snapshot schemas were 2/1/1 for applications/non-verified/verified evidence, and the negotiated MCP protocol was 2025-11-25.

## Observed results

All query processes started from a newly created empty directory that stayed empty. The same synthetic snapshot supplied seven searches and four lookups per interface for both caller-labelled and trusted-manifest modes. The tests compared expected IDs, order, evidence, counts and schema, and checked MCP pagination against CLI results. The MCP tool list contained only the two read-only tools `search_applications` and `get_application`. The PowerShell process imported the manifest from the extracted module ZIP and called the extracted CLI. The Python venv installed the wheel with the index disabled and called the same CLI. The NuGet consumer restored from a local-only feed into an empty package cache and its asset graph contained only the expected package.

Appending a newline to the snapshot after computing the trusted manifest caused CLI search/get to exit 1 with empty stdout. MCP refused at startup with `InvalidCatalogInput` and empty stdout. PowerShell search/get terminated without a result, the installed Python search/get raised an exit-1 error without stdout, and the NuGet consumer received `InvalidDataException`. A missing artifact path failed before extraction with exit 2 and named the missing option. The existing `OfflineCatalog` preset passed 4/4, and the existing standalone PowerShell and NuGet contract checks passed.

This evidence covers synthetic offline behavior for the four hashed candidates. Hosted gates, release checks, other platforms and live behavior are outside this receipt.

## Build commands

The standard builders ran from the clean artifact source revision. The retained cache contained only the required Linux runtime packs and dependencies. The stock locks enumerate multiple RIDs, so the build selected Linux x64 and used temporary lock projections that preserved the original package versions and content hashes. The dependency-free catalog needed an empty Linux RID entry under the explicit RID override. Locked mode stayed enabled. The standalone NuGet pack used its original RID-neutral lock. The generated lock projections and Python build intermediates were removed after packaging.

```bash
export DOTNET_ROOT=/tmp/tokenforge-sdk.68sqyp
export PATH="$DOTNET_ROOT:$PATH"
export DOTNET_CLI_HOME=/tmp/tf217/sdk-home
export NUGET_PACKAGES=/tmp/tf217/build-packages
export NuGetAudit=false RestoreSources=/tmp/tf217/feed
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
mkdir -p /tmp/tf217/{artifacts,sdk-home,feed}
find /tmp/tokenforge-sdk.68sqyp/packages -name '*.nupkg' -exec ln -s -t /tmp/tf217/feed {} +
cat >/tmp/tf217/NuGet.Config <<'CONFIG'
<configuration><packageSources><clear/><add key="local" value="/tmp/tf217/feed"/></packageSources></configuration>
CONFIG

python3 - <<'PY'
import json
from pathlib import Path
for name in ('Cli', 'Core', 'Credentials', 'Catalog'):
    source = Path(f'native/TokenForge.{name}/packages.lock.json')
    lock = json.loads(source.read_text())
    lock['dependencies'] = {
        key: value for key, value in lock['dependencies'].items()
        if key in ('net10.0', 'net10.0/linux-x64')
    }
    lock['dependencies'].setdefault('net10.0/linux-x64', {})
    source.with_name('packages.tf217.lock.json').write_text(json.dumps(lock, indent=2))
PY

cat >/tmp/tf217/offline-dotnet <<'SH'
#!/bin/sh
exec /tmp/tokenforge-sdk.68sqyp/dotnet "$@" -p:RestoreConfigFile=/tmp/tf217/NuGet.Config -p:RuntimeIdentifiers=linux-x64 -p:NuGetLockFilePath=packages.tf217.lock.json -p:UseSharedCompilation=false -m:1 -nr:false
SH
chmod +x /tmp/tf217/offline-dotnet
dotnet --info
pwsh -NoProfile -File scripts/Build-TokenForgeNative.ps1 -Runtime linux-x64 \
  -OutputPath /tmp/tf217/native -Dotnet /tmp/tf217/offline-dotnet
tar -czf /tmp/tf217/artifacts/TokenForge-linux-x64.tar.gz -C /tmp/tf217/native/linux-x64 .
pwsh -NoProfile -File scripts/Build-TokenForgePackage.ps1 \
  -OutputPath /tmp/tf217/artifacts -Dotnet /tmp/tf217/offline-dotnet
dotnet pack native/TokenForge.Catalog/TokenForge.Catalog.csproj -c Release \
  -o /tmp/tf217/artifacts -p:RestoreLockedMode=true -p:PackageVersion=0.0.0-local \
  -p:RestoreConfigFile=/tmp/tf217/NuGet.Config -m:1 -nr:false
/tmp/tf214-builder/bin/python -I -m pip --isolated wheel --no-index --no-deps \
  --no-build-isolation --wheel-dir /tmp/tf217/artifacts ./python
```

## Verification commands

Run from the verification checkout with Python 3.12+, PowerShell 7.6+, .NET SDK 10.0.401, and the four trusted local inputs. The Python runner prints artifact hashes, test subprocess commands and per-mode outcomes. The isolated consumer venv and NuGet restore use only the supplied packages.

```bash
export DOTNET_ROOT=/tmp/tokenforge-sdk.68sqyp
export PATH="$DOTNET_ROOT:$PATH"
export DOTNET_CLI_HOME=/tmp/tf217/sdk-home
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false NuGetAudit=false
export DOTNET_BUNDLE_EXTRACT_BASE_DIR=/tmp/tf217/bundle

python3 -I tests/InstalledCatalog.test.py \
  --source-revision 6c3ddf1169003f68012654e3f0641cdd72e4657b \
  --native-archive /tmp/tf217/artifacts/TokenForge-linux-x64.tar.gz \
  --module-zip /tmp/tf217/artifacts/TokenForge-0.48.0.zip \
  --wheel /tmp/tf217/artifacts/tokenforge_catalog-0.1.0-py3-none-any.whl \
  --nupkg /tmp/tf217/artifacts/TokenForge.Catalog.0.0.0-local.nupkg

mkdir -p /tmp/tf217/legacy
tar -xzf /tmp/tf217/artifacts/TokenForge-linux-x64.tar.gz -C /tmp/tf217/legacy
pwsh -NoProfile -File scripts/Invoke-TokenForgeLocalValidation.ps1 -Preset OfflineCatalog \
  -NativeExecutable /tmp/tf217/legacy/tokenforge -ReportPath /tmp/tf217/legacy.json
python3 -I tests/PublishedCatalogPowerShell.test.py \
  /tmp/tf217/legacy/src/TokenForge/TokenForge.psd1 /tmp/tf217/legacy/tokenforge
python3 -I tests/PublishedCatalogPackage.test.py
```

The missing-input check repeated the installed command with `--native-archive /tmp/tf217/absent.tar.gz`.
