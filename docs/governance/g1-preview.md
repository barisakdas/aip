Draft pending owner disposition D1/D5

# G1 experimental preview

Snapshot **pending** · tag, exact source commit, archive URL and SHA-256 await owner approval. The earlier draft.1 predates the current identity collector. No release or support commitment follows from this page.

| Surface | Standing | Boundary |
|---|---|---|
| [Core RFC](../../scripts/release/snapshot-scope.md#scope-23) and [decisions](../adrs/) | Accepted Core design where covered by accepted decisions | Core task state, claims and handoffs do not execute through the G1 change commands. |
| [G1 specification](../../protocol/governance/g1/README.md) | Proposed | A supplied-input merge verdict. The [catalog](../../protocol/governance/g1/catalog.json), [policy floors](../../protocol/governance/g1/README.md#21-policy--g1-policy-1), [layers](../../protocol/governance/g1/README.md#26-layers) and [vectors](../../protocol/governance/g1/vectors/README.md) travel together. |
| [P1](../../scripts/release/snapshot-scope.md#scope-24) | Proposed | Its tenant, run, assignment and context records have no automatic mapping to G1. |

G1 stores a per-change record in `.ai/changes/<id>/`. Its stages, claims, handoffs, returns and reopen events are declarations in that record. They neither advance a Core task nor grant a Core execution authorization. A policy persona is not an isolated process.

1. **Before merge** the verifier evaluates the supplied head, base, policy, actors, checks and approvals. Enforcement depends on a protected host and trusted publisher.
2. **Commit order** in strict mode concerns supplied history and a sufficient early signed quorum. An attested vote alone cannot establish that order. G1 cannot establish when local work began.
3. **Before execution** separate controls are needed for credentials, data access and restricted actions. A successful gate confers no such permission.

## Known limits of the pilot integration

- **One pilot repository.** The pilot integration (the publishing bridge and its App) is fixed to one pilot repository. No reusable GitHub integration is promised for this preview (decision-package item S-10, Proposed).
- **Web editor.** The pilot rejects single-parent commits that GitHub's web editor attributes to the `web-flow` committer. Only a verified two-parent web merge is allowed to carry that committer (S-9, Proposed). Web-editor edits to a pilot branch therefore stop the run. See [commit attribution](g1-free-pilot.md#commit-attribution) and [enforcement](g1-enforcement.md).

These two limits are drafts of the owner decision items. They are not recorded owner decisions.

See the [command and platform matrix](g1-support-matrix.md) for what each build of the CLI does and which platforms were tested. It is Proposed and experimental.

See [versioning](../VERSIONING.md), [security and support](../../SECURITY.md), [build scope](../cli/build.md), [enforcement](g1-enforcement.md) and [threat model](g1-threat-model.md). The [Free pilot](g1-free-pilot.md) used synthetic changes and a dedicated App. Current human qualification and deployment in another repository are pending. Shared GitHub Actions App identity alone is unsupported. No production, platform-wide or cross-implementation guarantee is offered.
