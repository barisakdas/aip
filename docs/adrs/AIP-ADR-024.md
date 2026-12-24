# AIP-ADR-024: Apache-2.0 Open Source and Draft-First Releases

- **Status:** Accepted
- **Date:** 2026-10-16
- **Decision:** Q-12
- **Scope:** AIP RFC v1.0 draft, Core and optional integrations as applicable

## Context
This decision resolves Q-12 from `.ai/analyses/open-questions.md` and is consistent with accepted ADR-004, ADR-007 and ADR-008 plus ADR-013–019. It does not silently close implementation details.

## Decision (normative)
AIP protocol documentation, reference Go CLI, templates, schemas, conformance fixtures and official Codex/Claude skills/adapters SHALL be published under Apache License 2.0 subject to provenance/IP clearance of all contributions and dependencies. Releases MUST clearly distinguish draft/preview conformance from stable protocol conformance. Stable v1.0 MUST NOT be claimed until published acceptance tests, support matrix, threat model, compatibility checks, migration rules and maintainer approval are satisfied. The initial release MAY support only new installations; existing-repository migration support must be stated explicitly. Publication MUST NOT include proprietary employer assets or sensitive project data.

## Consequences and constraints
AIP MUST distinguish machine-verifiable assertions from advisory or human-reviewed conclusions. Implementation MUST fail closed where required verification or authority is unavailable. Existing accepted ADRs take precedence over illustrative RFC examples.

## Required acceptance scenarios
Repository has LICENSE and notices; release notes state draft status and unsupported cases; stable-release gate rejects absent conformance evidence.

## Open implementation details (not ratified)
Confirm project copyright ownership/employer clearance, third-party licensing, repository governance, maintainer and security contact, supported platforms and Go versions, semver/prerelease plan, and migration/support promise.

## Traceability
- Input: `Q-12` in `.ai/analyses/open-questions.md`.
- Reconcile with: `docs/rfcs/AIP_RFC_v1.0.md`, schema decisions and AIP-001–015 backlog.
