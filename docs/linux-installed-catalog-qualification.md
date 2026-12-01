# Linux x64 installed catalog qualification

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
