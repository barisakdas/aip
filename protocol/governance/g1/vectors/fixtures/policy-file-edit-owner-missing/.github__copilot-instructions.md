<!-- aip-policy-digest: 3289d033f5ff376347667c5376c71bf2a906c91bf948b93933799e00ddeb2c51 -->
<!-- The line above holds the SHA-256 of the policy file (a placeholder in the template). Update it in the same pull request as every policy change, or `aip gate check` reports ADP-STALE. -->

# AIP G1 adapter for .github/copilot-instructions.md (GitHub Copilot)

This file adds no rules and overrides nothing. The canonical rules are the policy file `.ai/standards/aip-governance.yaml` and the persona briefs in `.ai/personas/`. This file only helps you cooperate early. The merge gate (`aip gate check`) decides, not you and not this file.

## For every change

1. Create the change record with `aip change init --change <changeId> --title "..." --requester <kind:id>` (it writes `.ai/changes/<changeId>/change.yaml`).
2. Produce every stage deliverable in policy order, following the persona brief for that stage.
3. Record every question with `aip change decision add` (resolve with `decision resolve`). An open blocking question blocks the merge: stop the work that depends on it until a human has answered, and record who answered (`--by human:<id>`). A recorded answer is not proof; it binds only when a human approves that stage's gate. An assumption lets work continue and is shown to the final approver.
4. Cite the context sources you used, with version and digest.
5. Set `escalate: true` when you are unsure (`aip change submit --escalate`).
6. Before working on a stage, run `aip change status` (or `aip gate status`) and take only an action it lists as legal.
7. Run `aip change claim --stage <stage> --actor <kind:id[:tool]>` before you start a stage and `aip change submit` (same flags, plus `--deliverable <file> [--source <sourceId@version@sha256>]`, or `--source <sourceId@version@file:<saved copy of what you read>>` to let the command compute the digest) when its deliverable is done. The commands write the event, the stage entry and the digests; do not edit `events:` or `stages:` by hand.
8. When you hand work to someone else, run `aip change handoff` with a reason.
9. When a review finds a problem, run `aip change return --target` for the stage that must be reworked, with a reason. Never fix another persona's deliverable silently.
10. When you resume in a new session, start from `aip change status --change <changeId>` (the change directory your branch adds), not from memory. Continue under the same actor id when the same agent role resumes its own work. A stage held by another actor stays theirs: its holder records `aip change handoff` or `aip change release`, or, once the claim is older than `lifecycle.claimTtlHours` (default 72 hours; `aip change status` shows `takeover-after`), another actor may take it over with `aip change claim`.

## Never

- Approve anything, run `aip change approve` (approvals are for humans with their own key), or create or edit files under `approvals/`.
- Hold or request a signing key.
- Edit the policy, adapters or CI files without saying so.
- Declare a risk lower than you believe it is.
- Mark a check as passed.
- Skip a stage for speed or token cost.
- Edit `events:` or anything under `approvals/` by hand, or reorder earlier events.
- Submit for a stage you do not hold.
- Use another actor's id (another session's or a human's) to take over a stage it holds.
