# AIP-ADR-018: Policy-Accepted Local Evidence and Independent CI

- **Status:** Accepted
- **Date:** 2026-10-15
- **Decision:** Q-06
- **Applies to:** AIP RFC v1.0 draft (Core MVP)

## Context
A task must not be closed from agent-authored `passed` text. Local CLI receipts are inspectable but do not withstand an attacker who can modify runner, policy and receipts. Some organizations require independently authenticated CI evidence.

## Decision (normative)
1. Every required verification check **MUST** specify admissible evidence source(s) and provenance policy. An agent-authored assertion or manually edited `passed` field **MUST NOT** establish a required pass.
2. Lite Core **MAY** accept locally generated evidence when the project policy explicitly trusts the invoked local runner/store and the recorded result binds to the verified revision, command/check identity, tool/run identity, outcome, time and retrievable evidence reference.
3. The reference CLI **MUST** verify source admissibility, required metadata, integrity/reference retrieval and revision/policy freshness before using evidence for closure. Missing, failed, skipped, `not_run`, unknown, stale, untrusted or inaccessible required results **MUST** block `done`.
4. Projects with policies requiring independently authenticated CI **MUST** obtain and verify that source; local runner results **MUST NOT** silently substitute, even in Lite.
5. Evidence collection **MUST** be explicit and bounded; `validate` **MUST NOT** execute project-defined commands. Approved `verify` checks **MUST** be launched under command, path, timeout, environment and output-capture restrictions.
6. AIP **MUST** accurately communicate the local trust limit: when the agent can write both runner state and evidence in the same trust boundary, local receipts do not provide tamper-resistant or independently authenticated provenance.
7. Authenticating evidence from an external CI service is an optional later adapter, not a prerequisite for local Lite use unless the project's own policy mandates it.

## Consequences and boundaries
This decision defines evidence admissibility, not a blanket certification of software safety. CI authentication depends on configured platform trust and must be tested separately. Q-10 governs retention and redaction specifics.

## Required acceptance tests
- Fabricated `passed` YAML is rejected as closure evidence.
- Stale, tampered, missing or wrong-source required evidence blocks `done`.
- A CI-mandated check cannot be satisfied by a local run.
- Read-only validate executes no repository command; verify enforces approved-command bounds.

## Implementation details still requiring specification
Security owner approval of the concrete local provenance model and CI trust adapter is still required before declaring those mechanisms production-safe. Define digest strategy and runner receipt schemas in verification contracts.
