# Review an empty historical lab lookup

An operator can acknowledge one historical `UnboundPartial` after inspecting
the original private evidence. This records that the failed lookup returned
zero rows. The failed AppID and selection order remain unknown. The decision
affects [publisher preflight](appid-batch-review.md#automatic-publication-to-tokenforge)
only. It grants no publication authority, supplies no evidence for promotion,
and leaves registration, cooldowns and publication reconciliation untouched.

## Operator procedure

1. Identify the exact run directory in private state. Review all three files
   against the retained originals. The legacy readback must contain only
   `checkedAt`, `catalogCommit`, `issue`, `failure` and `rows`, with
   `failure = LookupFailed` and `rows = []`. The original #151 worker snapshot
   must match the configured issue and contain candidates. The issuer's draft
   must match the readback and contain zero records. Missing files, a nonempty
   prefix, a selection binding or `RegistrationUncertain` rule out this action.
2. Check the exact file bytes privately, for example with
   `sha256sum "$state/$run"/{readback,issue,reviewed-draft}.json` in Bash.
   Use the three reviewed lowercase SHA-256 values below. Supply a reason
   of 1–1000 characters after trimming. Include a private review reference
   if useful. Keep secrets out of the note because arguments can appear in
   process listings and shell history.
3. Run the explicit action once as the state owner.

```bash
python3 scripts/Invoke-TokenForgeLabCatalogPublication.py \
  --repo "$repo" --config "$config" --state "$state" --journal "$journal" \
  --resolve-legacy-empty "$run" \
  --readback-sha256 "$readback_sha256" \
  --issue-sha256 "$issue_sha256" \
  --draft-sha256 "$draft_sha256" \
  --note "$note"
```

The common CLI requires `--repo` and `--journal`. This action uses neither
path. It takes the nonblocking worker lock, refuses any
`registration-pending.json` entry (including a broken link), and validates
the private run directly from disk. It performs no Git, network, queue,
authentication, signing or publication operations. It needs no signing key.
Use a separate invocation for `--preflight`, which **does** read the remote tip.

## Audit and integration contract

The only new state besides the usual lock is the private file
`$state/.legacy-empty-review-$run.json`. Exclusive creation preserves existing
reviews. Keep this hidden file with the original evidence. It records
`format = TokenForgeLegacyEmptyReviewV1`, the run name, a filename-to-SHA-256
map in `pins`, UTC `reviewedAt`, the trimmed `note` and a SHA-256 of the
canonical JSON before adding `sha256`. The checksum detects accidental edits.
Anyone who can rewrite private state can recompute it. Retain independent
copies for audit.

* Exit 0 returns JSON with `status`, `run` and `reviewedAt`. First success is
  `Acknowledged`. An exact retry returns `AlreadyAcknowledged` with the original
  timestamp. A conflicting note, stale pins, unsafe file, busy lock or other
  refusal exits 1. Invalid CLI combinations or malformed pins exit 2.
* Preflight revalidates the review and all three original files on every
  invocation. A valid acknowledgement appears only in `acknowledgedRuns`
  as `{"run":"…","reviewedAt":"…"}`. It leaves `runs` and `partialRuns` free
  for blocking runs and bound partials respectively. Neither report includes
  the private note or file digests.
* Treat preflight `status = Blocked` (exit 2) as authoritative. The independent
  boolean `registrationPending` blocks even with a valid acknowledgement.
  Other runs, transaction checks and `RemoteTipUnavailable` still apply.
  `Clear` exits 0. Older reports can omit both new fields.
* Changed bytes, mismatched bindings or malformed reviews block with
  `runs[].reason = InvalidLegacyEmptyReview`. A malformed review filename
  omits the run identifier. Missing, unsafe or corrupt original evidence can
  also yield the existing run diagnostics. A review left behind without its
  run blocks. A missing review restores the original `UnboundPartial`.
  Preserve all files and investigate discrepancies before retrying.
