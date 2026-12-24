# AIP-ADR-023: Codex and Claude Optional Agent Adapters

- **Status:** Accepted
- **Date:** 2026-10-16
- **Decision:** Q-11
- **Scope:** AIP RFC v1.0 draft, Core and optional integrations as applicable

## Context
This decision resolves Q-11 from `.ai/analyses/open-questions.md` and is consistent with accepted ADR-004, ADR-007 and ADR-008 plus ADR-013–019. It does not silently close implementation details.

## Decision (normative)
AIP Core MUST remain agent/provider independent. Initial optional integrations SHOULD target Codex and Claude as separately maintained adapters with identical canonical contract references and CLI gate semantics. A vendor-neutral AGENTS.md MAY act as the default entry point. Removing all adapters MUST leave Core artifacts usable. External skill-format compatibility MUST only be claimed for explicitly pinned and tested versions; no agent adapter may approve its own restricted actions or override CLI/CI verification.

## Consequences and constraints
AIP MUST distinguish machine-verifiable assertions from advisory or human-reviewed conclusions. Implementation MUST fail closed where required verification or authority is unavailable. Existing accepted ADRs take precedence over illustrative RFC examples.

## Required acceptance scenarios
Same story proceeds across Codex and Claude with shared artifact references; remove both adapters and core validation remains functional; stale adapter digest fails validation.

## Open implementation details (not ratified)
Pin current agent skill file specifications and supported tested versions at implementation time; define adapter files, generation strategy, compatibility fixtures and documented degradation when a given agent cannot enforce an instruction.

## Traceability
- Input: `Q-11` in `.ai/analyses/open-questions.md`.
- Reconcile with: `docs/rfcs/AIP_RFC_v1.0.md`, schema decisions and AIP-001–015 backlog.
