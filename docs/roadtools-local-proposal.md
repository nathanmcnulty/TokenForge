# Review a local ROADtools scope proposal

Use an existing local Git repository containing the reviewed full upstream commit and independently record the SHA-256 of the committed `roadtx/roadtools/roadtx/firstpartyscopes.json` blob. Supply one existing app UUID, one resource UUID already listed under that app, and the case-sensitive scope value to append.

```sh
python3 scripts/New-TokenForgeRoadtoolsProposal.py \
  --repo /local/ROADtools --commit "$COMMIT" --baseline-sha256 "$BASELINE_SHA256" \
  --app-id "$APP_ID" --resource-id "$RESOURCE_ID" --scope "$SCOPE" \
  --evidence claim.json --evidence-bytes retained-public-source.txt > proposal.json
```

The evidence reviewer must verify that the retained public source directly corroborates the exact app, resource, and scope together and is independent of ROADtools. Resource permission definitions alone and observed token scopes are insufficient. Keep the retained bytes with the review record. The script checks the supplied attestation and content hash. The reviewer is responsible for verifying public accessibility and the source's identity, independence, and meaning. URL validation is offline and syntactic. It checks HTTPS authority and port syntax, rejects recognizable local or nonpublic hostnames and IP literals, and performs no DNS lookups or network requests. A hostname that passes these checks may still resolve to a private address or be inaccessible to the public.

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

The JSON `preflight` field reports one of these results.

- `already-in-upstream` means the exact scope is present in the verified pinned catalog. You can omit both evidence flags for this check. The command returns exit 1 with `status: "no-proposal"`.
- `insufficient-or-ambiguous-evidence` means the exact scope is absent and the evidence is missing or failed validation. The command returns exit 1 with `status: "no-proposal"` and a reason.
- `eligible-local-draft` means the exact scope is absent and the single independently sourced claim passed validation, including reviewer acceptance. The command returns exit 0 with `status: "proposal"`, the unified diff, and a binding covering the pinned commit, catalog blob hash, retained source hash, attestation hash, and UTF-8 diff hash.

A proposal with `approval: null` is pending review. After reviewing the diff, put the output's exact `binding` object in a separate decision file alongside `"decision": "approve"` and `"reviewer": "<proposal reviewer's name>"`. Rerun the same command with `--approval decision.json` to verify the binding and include the decision in the output. Existing single-claim approvals remain valid when the binding matches.

Stale approval and invalid baseline or subject inputs return exit 1 with a JSON `no-proposal` reason. Command-line syntax errors such as missing required flags or unknown options return exit 2 with an argparse diagnostic on stderr and empty stdout. The command reads local Git objects and files and writes its review record to stdout. It works offline and leaves the Git repository untouched.
