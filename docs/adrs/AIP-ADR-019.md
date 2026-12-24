# AIP-ADR-019: Independent Pre-Action Human Approval Authority

- **Status:** Accepted
- **Date:** 2026-10-15
- **Decision:** Q-07
- **Applies to:** AIP RFC v1.0 draft (Core MVP)

## Context
ADR-008 requires authenticated pre-action approval for restricted operations, but a repository-local approval file writable by the agent cannot prove independent human authorization.

## Decision (normative)
1. Authorization decisions **MUST** come from a human-controlled authority that is independent of agent-authored task text. Approval records **MUST NOT** be considered valid solely because they appear within the repository.
2. Low-risk operations **MAY** proceed unattended only within declared scope and existing tool permissions. High-risk restricted actions **MUST** receive valid authorized human approval **before** execution. Medium-risk actions with side effects **MUST** require prior approval unless an explicit, trusted policy permits the specific action category.
3. Approval **MUST** bind the authorized identity, specific operation/category, scope fingerprint, outcome, timestamp, validity/expiry, and revocation status; the reference CLI **MUST** validate these before an AIP-controlled side effect.
4. Missing classification **MUST** default at least to medium; risk downgrades and scope expansion **MUST NOT** bypass evaluation. Material scope/identity/policy changes **MUST** trigger reauthorization as applicable.
5. Core **MUST** expose an authorization-verifier interface. A local implementation **MAY** use a separately controlled approval store only where the authorized human has effective write control and agent processes lack that capability.
6. If independent authorization cannot be established (for example, unrestricted same-user agent access), AIP **MUST** report the boundary as unsupported and **MUST** block restricted actions rather than issue a self-approval.
7. AIP checks apply to actions it performs or gates; AIP **MUST NOT** claim it can prevent out-of-band agent actions. Tool sandboxing, OS credentials and organization controls remain external security boundaries.

## Consequences and boundaries
An approval is permission for a defined operation, never a waiver for a failed required technical check. CLI design must avoid a fake security boundary when invoked by an unrestricted AI agent.

## Required acceptance tests
- An agent-written approval document is rejected.
- High-risk operation without timely approved scope is blocked before any side effect.
- Medium risk side effects without trusted explicit allowance require approval.
- Expired, revoked, mismatched identity/scope or risk-downgraded approvals fail.
- Same-privilege unseparated approval store cannot authorize restricted execution.

## Implementation details still requiring specification
Security owner must choose and threat-model the concrete human identity/approval mechanism before AIP-007/AIP-008 side-effect implementation; define authorization receipt formats and local operating constraints.
