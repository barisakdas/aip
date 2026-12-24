# Persona briefs

A **persona** is a role contract that a human or an agent fills. Personas are an open registry: the policy lists them, the six here (`tech-lead`, `architect`, `developer`, `reviewer`, `qa`, `security`) are a starting set.

## A persona is more than a prompt

- The **contract** lives in the policy (`.ai/standards/aip-governance.yaml`): who may fill it, which sources and tools it may use, who it escalates to, which stage it owns, its deliverable gate and its independence from other stages. `aip gate check` verifies it at merge.
- The **brief** (these files) is guidance for the person or agent filling the role. It helps them produce the right deliverable early. It enforces nothing and adds no rules.

## Sources and MCP

The policy declares per persona which context sources it may use (`sources`, for example Confluence or Jira, read-only). A persona cites the source `version` and `sha256` it used in the change record. The gate checks that declaration and citation; it makes no live call and does not prove the page was read or access was controlled. How to connect agents to those systems through MCP or another adapter, and what to do when none exists, is in [`../mcp/README.md`](../mcp/README.md).

## Add a persona (for example `dba`, `sre`, `product-owner`, `compliance`)

1. Add the persona to `personas` in the policy (id, title, purpose, `fills`, `sources`, `tools`, `escalatesTo`).
2. Add a stage for it with its `dependsOn`, `subject`, `reviews`, `requiredChecks` and a gate (modes and `minApprovals` per tier, `approverRoles`). Make sure an approver holds those roles.
3. Add a brief `<id>.md` here: purpose, inputs, deliverable with required sections, independence rule, question/assumption/escalation guidance, must-nots.
4. Merge the policy change through the gate (it is a protected, high-risk change). Update the adapter digests afterwards.
