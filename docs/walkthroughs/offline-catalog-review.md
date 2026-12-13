# Practice offline catalog review

Review a fictional sign-in audience conflict for Paper Lantern Archive. You
will inspect both claims, acknowledge the conflict, and verify that a moved
copy reproduces the history byte for byte.

Use Linux with Bash, Python 3.10 or later, Git 2.29 or later, and standard
Linux utilities. From the extracted kit root or TokenForge checkout, start a
dedicated session with `bash` and run the blocks in order there. Strict mode, noclobber, the
restrictive umask, and any exit on failure stay within that session. Keep
the fixture and review outputs local in the private scratch directory.

## Create the inputs and prepare a round

```bash
set -euo pipefail
umask 077
set -o noclobber
checkout=$PWD
work=$(mktemp -d "${TMPDIR:-/tmp}/tokenforge-review.XXXXXXXX")
printf 'Scratch directory %s\n' "$work"
mkdir "$work/home"
cd "$work"

local_python() {
  env -i PATH="$PATH" HOME="$work/home" LC_ALL=C \
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
    GIT_ALLOW_PROTOCOL= GIT_TERMINAL_PROMPT=0 python3 -s -B "$@"
}
review() {
  local_python "$checkout/scripts/Run-TokenForgeCatalogReview.py" "$@"
}
pin() {
  sha256sum -- "$1" | cut -d ' ' -f 1
}

local_python "$checkout/examples/offline-catalog-review/make_fixture.py" fixture
plan_pin=$(pin fixture/plan.json)
baseline_pin=$(pin fixture/baseline.json)
review prepare --catalog-repo fixture/catalog --plan fixture/plan.json \
  --plan-sha256 "$plan_pin" --baseline fixture/baseline.json \
  --baseline-sha256 "$baseline_pin" --output prepared > prepared.json
cat prepared.json
prepared_pin=$(pin prepared/BUNDLE.json)
```

The generator requires a new destination. It extends the bundled fictional
search snapshot with one resource and one synthetic scope observation. It
creates a local Git commit with a fixed identity and timestamp solely to
make the fixture reproducible. The real audit CLI builds the baseline
from that commit. The plan pins two fabricated directory observations.

The Git ID and SHA-256 pins bind the exercise to specific bytes. The
observation labels and the `approvedConfigurationReadback` input name
describe the tool's schema. The fixture provides no tenant evidence or
approval. For real evidence, retain pins separately from the files they
verify and validate the source before relying on its claims.

## Inspect, draft, and apply

```bash
review cases --bundle prepared --bundle-sha256 "$prepared_pin" \
  --actionable > queue.json
case_id=$(local_python -c '
import json
with open("queue.json") as stream:
    case, = json.load(stream)["cases"]
print(case["caseId"])
')
review cases --bundle prepared --bundle-sha256 "$prepared_pin" \
  --case-id "$case_id" > case.json
cat case.json
```

Check the open `SignInAudience` conflict. The January 2 observation says
`AzureADMyOrg` and the January 3 observation says `AzureADMultipleOrgs`.
The latest dated claim makes the case eligible for private candidate review.
For this exercise, acknowledge the conflict and preserve both claims.

```bash
review draft-decisions --bundle prepared --bundle-sha256 "$prepared_pin" \
  --decided-on 2026-01-04 \
  --decision "$case_id" acknowledged "Reviewed both fictional observations." \
  > decisions.json
cat decisions.json
decision_pin=$(pin decisions.json)
review review --bundle prepared --bundle-sha256 "$prepared_pin" \
  --decisions decisions.json --decisions-sha256 "$decision_pin" \
  --output reviewed > reviewed.json
reviewed_pin=$(pin reviewed/BUNDLE.json)
rounds=(--round prepared "$prepared_pin" --round reviewed "$reviewed_pin")
review replay-chain --catalog-repo fixture/catalog "${rounds[@]}" \
  --case-progress > progress.json
local_python -c '
import json
with open("progress.json") as stream:
    print(json.load(stream)["rounds"][1]["reviewerStateTransitions"])
'
```

Expect `{'open': {'acknowledged': 1}}`. The decision records the reviewer's
state and rationale. Both audience values remain in the audit.

## Export, move, and replay

```bash
review replay-chain --catalog-repo fixture/catalog "${rounds[@]}" > original-receipt.json
review export-chain --catalog-repo fixture/catalog "${rounds[@]}" \
  --output exported > export.json
chain_pin=$(pin exported/chain.json)
mkdir moved
mv -- exported moved/chain
```

The export uses relative round paths and retains the sealed decision and
evidence files. Keep the fixture Git repository available separately.
Try an intentionally incorrect manifest pin. A mismatch must return
status 1, explain the failure on stderr, and issue no receipt on stdout.

```bash
wrong_pin=$(printf '%064d' 0)
status=0
review replay-chain --catalog-repo fixture/catalog \
  --chain-manifest moved/chain/chain.json --chain-manifest-sha256 "$wrong_pin" \
  > rejected.json 2> rejected.err || status=$?
test "$status" -eq 1
test ! -s rejected.json
test -s rejected.err
cat rejected.err

review replay-chain --catalog-repo fixture/catalog \
  --chain-manifest moved/chain/chain.json --chain-manifest-sha256 "$chain_pin" \
  > moved-receipt.json
cmp original-receipt.json moved-receipt.json
sha256sum moved-receipt.json
```

Recovery uses the pin saved before the move. `cmp` succeeds silently when
replay reproduces the exact receipt. The fixture catalog commit is
`43efdf682b8e16a155abcca8e7322c344542da61` and the expected receipt SHA-256 is
`d0e82a79390fe4ed28a0c035d375da53ea88a630a5a478dbe8b9bd262c3a63f8`.
Repeat from a fresh scratch directory to compare the hash across runs.
Exit the dedicated Bash session when finished. Keep or discard only the
scratch directory printed at the start.

For real baselines and independently retained evidence, use the
[offline catalog review guide](../offline-catalog-review.md).
