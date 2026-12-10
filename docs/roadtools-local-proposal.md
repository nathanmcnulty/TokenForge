# Review a local ROADtools scope proposal

Use an existing local Git repository containing the reviewed full upstream commit and independently record the SHA-256 of the committed `roadtx/roadtools/roadtx/firstpartyscopes.json` blob. Supply one existing app UUID, one resource UUID already listed under that app, and the case-sensitive scope value to append.

```sh
python3 scripts/New-TokenForgeRoadtoolsProposal.py \
  --repo /local/ROADtools --commit "$COMMIT" --baseline-sha256 "$BASELINE_SHA256" \
  --app-id "$APP_ID" --resource-id "$RESOURCE_ID" --scope "$SCOPE" \
  --evidence claim.json --evidence-bytes retained-public-source.txt \
  --corroboration second-claim.json --corroboration-bytes second-public-source.txt > proposal.json
```

Use the same attestation format for both claims. Each must independently support the exact app, resource, and case-sensitive scope together. The evidence reviewer must verify that both sources are public, independent of ROADtools and each other, and directly support the reported claim. Mirrors, citations of the same underlying claim, resource permission definitions alone, and observed token scopes are insufficient. Keep both retained sources with their attestations. The script checks each attestation, reviewer acceptance, and SHA-256, and requires distinct supplied URLs and distinct retained bytes. Those checks leave source independence and interpretation to the reviewer. URL validation checks HTTPS syntax and rejects recognizable local or nonpublic hostnames and IP literals without DNS lookups or network requests.

```json
{
  "kind": "public-exact-app-resource-scope",
  "derivation": "independent-public-source",
  "source_url": "https://example.org/public-claim",
  "subject": {
    "app_id": "11111111-1111-1111-1111-111111111111",
    "resource_id": "22222222-2222-2222-2222-222222222222",
    "scope": "Fixture.Exact"
  },
  "sha256": "<SHA-256 of retained source bytes>",
  "reviewer": "<evidence reviewer's name>",
  "decision": "accept"
}
```

Read the JSON `preflight` field for the result.

- `already-in-upstream` means the exact value is present in the verified pinned catalog. You can omit the evidence flags for this check. The command returns exit 1 with `status: "no-proposal"`.
- `insufficient-or-ambiguous-evidence` means the exact value is absent but the supplied evidence is missing or failed validation. The command returns exit 1 with `status: "no-proposal"` and a reason.
- `eligible-local-draft` means the exact value is absent and both attestations passed validation. The command returns exit 0 with `status: "proposal"`, the unified diff, and a binding covering the pinned commit, catalog blob hash, both source hashes and attestations, and the UTF-8 diff hash.

A proposal with `approval: null` is pending review. After reviewing the diff, put the output's exact `binding` object in a separate decision file alongside `"decision": "approve"` and `"reviewer": "<proposal reviewer's name>"`. Rerun the same command with `--approval decision.json` to verify the binding and include the decision in the output. Decisions recorded before corroboration was added need a fresh review against the new binding.

Stale approval and invalid baseline or subject inputs return exit 1 with a JSON `no-proposal` reason. Command-line syntax errors return exit 2 with an argparse diagnostic on stderr and empty stdout. The command reads local Git objects and files and writes its review record to stdout. It works offline and leaves the Git repository untouched.
