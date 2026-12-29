# Current handoff

Main includes the shipped CLI/MCP search and handoff, discovery reporting and replay, the exact-AppId queue, the public catalog publisher and the frozen-selection export check. The [roadmap](roadmap.md) links their receipts, pinned M4 qualifications and merged stabilization PRs. Declared release-candidate support remains [Linux x64 offline](native-releases.md).

[#113](https://github.com/nathanmcnulty/TokenForge/issues/113) closed after independently reviewed catalog publication, readback and retry. [#115](https://github.com/nathanmcnulty/TokenForge/issues/115) closed after the scoped VM cycle. [#151](https://github.com/nathanmcnulty/TokenForge/issues/151) remains the exact-AppID review queue, with [direct lab readback required for verified promotion](issue-151-first-batch.md). [#116](https://github.com/nathanmcnulty/TokenForge/issues/116) closed on weekly CI scope after [#195](https://github.com/nathanmcnulty/TokenForge/pull/195). Live stale and relevant-change assessment coverage remains unqualified. See the [operational closeouts and remaining acceptance](goals/01-trustworthy-bounded-collector.md#operational-backlog-reconciliation).

Start with the [current scope matrix](roadmap.md#current-scope-and-acceptance) and the [packaged offline walkthrough](a2-catalog-mcp.md). The current milestone uses local Linux validation.

## Recover the December public review

Use a full clone containing the `discovery-data` history. Run
`python3 -IB scripts/Invoke-TokenForgeOfflineReviewValidation.py --preset Regression`
with Python 3.11+, Git and OpenSSH `ssh-keygen`. This checks all 191 priority
names, verifies the signed audience evidence and compares the replay with
published commit `1bd8e76`. See [local validation](local-validation.md)
and the [operator guide](next-release.md) for release checks.

Git preserves the public inputs. Private worker records and operational
evidence require a [separate restore drill](evidence-retention.md#retention-and-restore-drills).
A successful local restore does not establish recovery after host loss.

## Offline catalog review and handoff

Use the [offline review runbook](offline-catalog-review.md) to prepare a round from pinned local inputs. For received artifacts, obtain the expected pins from a trusted record independent of the delivery.

- **Standalone source kit ZIP.** Verify and extract with a separately obtained, trusted `Expand-TokenForgeOfflineReviewKit.py`. Supply the ZIP SHA-256 with `--archive-sha256` and the full TokenForge source commit with `--source-commit`. [Receive the source kit](offline-review-kit.md#verify-and-extract-a-received-archive).
- **Portable sealed chain.** Run `replay-chain` against a local catalog repository containing the pinned commits. Supply `--chain-manifest` with `--chain-manifest-sha256`, or pass the exact round directories and their digests in order with repeated `--round`. If using the optional catalog pack in place of the repository, pass `--catalog-pack` with its own `--catalog-pack-sha256`. [Replay a sealed audit](offline-catalog-review.md#reproduce-a-sealed-audit) or [replay with a catalog pack](offline-catalog-review.md#include-the-catalog-for-offline-replay).
- **Chain report bundle.** Run `verify-chain-report` with the independent `manifest.json` SHA-256 as `--manifest-sha256` to check the report inventory and file bytes. Use `replay-chain` with the pinned source inputs to reproduce the underlying review. [Verify a standalone report bundle](offline-catalog-review.md#verify-a-standalone-report-bundle).
- **Private audience candidate.** Run the candidate verifier with a local repository containing the pinned public catalog objects and the exact original review round. Supply the candidate directory's `BUNDLE.json` SHA-256 (`candidateBundleSha256`) as `--candidate-sha256`. That manifest binds the enclosed Git bundle. Supply the original round's digest with `--review-bundle-sha256` and, for a continuation, the prior candidate and its own pin. [Verify a private audience candidate](offline-catalog-review.md#stage-and-verify-a-private-audience-candidate) and [continue a prior candidate](offline-catalog-review.md#continue-a-prior-candidate).
- **Generic restored evidence archive.** Verify the restored inventory and file bytes using the independent `SHA256SUMS` SHA-256 recorded in the TokenForge evidence index as `--manifest-sha256`. [Verify a restored bundle](evidence-retention.md#verify-a-restored-bundle).

Keep real review inputs, chain exports, reports and audience candidates private. Public release requires its own review. The [local `Review` and `Handoff` presets](local-validation.md#offline-review-and-handoff-source-fixtures) exercise source-only fixtures. Installed CLI and MCP workflows use the [Linux x64 offline release candidate](native-releases.md).

## Earlier work

See the [archive](archive/README.md) for older handoffs, goal reviews and validation receipts.
