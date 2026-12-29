# Historical work

Start with the [current handoff](../HANDOFF.md) and [roadmap](../roadmap.md) for supported workflows.

- [Earlier handoffs](handoff-history.md) preserve past decisions and their original operating context.
- [Goal reviews](goals/) cover completed experiments, canaries and offline acceptance.
- [Receipts](receipts/) contain historical results. The [validation index](../history/validation-receipts.md) links to pinned revisions for reproduction.

The native and module package builders select some receipts from the top level of
`docs/` by filename. Those files stay alongside the shipped guides so package
links and source checks continue to work. The issue #151 coverage file also
remains an input to current catalog tools.

## Parked Goal 6 work

The [canary decision](goals/goal6-canary-decision.md) and [Sealer follow-up](goals/goal6-sealer-followup.md)
record the boundaries of the offline work. The JavaScript transport, canary
control and Sealer scripts remain at their recorded paths for source identity
checks and fixture tests. They are outside routine validation. Use the
[operator runbook](../goal6-operator-runbook.md) for the packaged workflow.
