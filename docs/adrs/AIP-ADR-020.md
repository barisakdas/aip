# AIP-ADR-020: Mandatory Objective Gates Have No Waivers

- **Status:** Accepted
- **Date:** 2026-10-16
- **Decision:** Q-08
- **Scope:** AIP RFC v1.0 draft, Core and optional integrations as applicable

## Context
This decision resolves Q-08 from `.ai/analyses/open-questions.md` and is consistent with accepted ADR-004, ADR-007 and ADR-008 plus ADR-013–019. It does not silently close implementation details.

## Decision (normative)
Required objective checks MUST NOT be overridden, waived, or reclassified as passed by human approval, agent recommendation, or profile. A check that is failed, missing, stale, skipped, not_run, unknown, or untrusted MUST block done. Project policy MAY add checks; revisions to policy MUST be prospective, versioned, authorized, and must invalidate evidence affected by changed requirements. Human approval permits restricted actions but cannot replace verification.

## Consequences and constraints
AIP MUST distinguish machine-verifiable assertions from advisory or human-reviewed conclusions. Implementation MUST fail closed where required verification or authority is unavailable. Existing accepted ADRs take precedence over illustrative RFC examples.

## Required acceptance scenarios
Story with failed required unit test cannot reach done; human-approved bypass is rejected; removing a required check from an active story invalidates prior evidence.

## Open implementation details (not ratified)
Define a versioned required-check registry, its applicability rules, and how unavailable tools are reported. Policy reductions need governance outside story closure; no silent removal of a failing required check.

## Traceability
- Input: `Q-08` in `.ai/analyses/open-questions.md`.
- Reconcile with: `docs/rfcs/AIP_RFC_v1.0.md`, schema decisions and AIP-001–015 backlog.
