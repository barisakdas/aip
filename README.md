<div align="center">

# AIP — AI Implementation Protocol

**One set of rules for every software change, whoever writes it: a person, Claude, Codex, Copilot, Gemini or the next agent.**

[![Status: draft](https://img.shields.io/badge/status-draft-orange)](#project-status)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Go 1.27.5](https://img.shields.io/badge/go-1.27.5-00ADD8)](docs/cli/build.md)
[![Dependencies: vendored](https://img.shields.io/badge/dependencies-vendored%2C%20offline-success)](THIRD_PARTY_NOTICES.md)

**English** · [Türkçe](README.tr.md)

</div>

---

## Why AIP exists

AI coding agents write working code quickly. They also skip the analysis, guess where they should ask, ignore the company's standards, and approve their own work if nothing stops them. Each agent tool has its own instruction file, so a rule written for one is unknown to the next.

AIP moves the rules out of the agent and into the repository:

- The **company writes one policy**: which stages a change goes through, who may fill each role, which sources they must read, which checks must pass, who may approve.
- **Any agent or person** does the work, following that policy.
- **One gate at merge** checks the result. It does not ask who wrote the code. It asks whether the rules were followed, and it blocks the merge when they were not.

An instruction file asks an agent to behave. The gate does not ask.

## What AIP is

AIP is an idea and one implementation of it.

| Part | What it is | Where |
|---|---|---|
| **The protocol** | A written specification of the gate: the documents, the digests, the rules and the cases that must be refused. It is written apart from the code, so another tool can implement it | [G1 specification](protocol/governance/g1/README.md) |
| **Public test vectors** | Fixed cases with their expected verdicts, and exact bytes for the digests and signatures. Another implementation can compare its answers without running ours | [Vectors](protocol/governance/g1/vectors/README.md), [implementer guide](docs/governance/g1-implementer-guide.md) |
| **The reference implementation** | `aip`, a command-line tool written in Go. One binary, dependencies vendored, builds and runs offline | [Build and test](docs/cli/build.md) |
| **Templates** | A reference policy, agent instruction files, persona briefs and CI job templates to copy into your repository | [Adoption checklist](templates/g1/README.md) |

AIP is not a hosted service and nothing runs on our side. You build the tool and run it on your own machines and in your own CI. "G1" on this page is the name of the part published here: the governed change gate. No second, independent implementation exists yet.

## How a change flows

```mermaid
flowchart LR
    A[Analysis] --> D[Design] --> V[Develop] --> R[Review] --> Q[QA] --> S[Security] --> F{{Final human approval}}
    F --> M([Merge])
    R -. return with a reason .-> V
    R -. return with a reason .-> D
    Q -. return .-> V
    S -. return .-> V
```

Every stage runs for every change. None can be skipped. What changes with risk is **who operates the gate after each stage**: a machine check or a person.

| Risk tier | How it is decided | Gates operated by a person (reference policy) |
|---|---|---|
| **Low** | Only paths the policy marks low (for example documentation) | Review, final approval |
| **Medium** | The default | Analysis, design, review, final approval |
| **High** | Paths the policy marks high (authentication, payments, the policy itself) | Every gate, two approvers each |

The risk tier is **computed from the files the change touches**. The author can raise it, never lower it. Lowering needs a signed approval from someone the policy authorizes.

## What the gate guarantees

| The gate blocks the merge when… | Why it matters |
|---|---|
| a stage or its deliverable is missing | No code without analysis and design |
| a required check failed or is missing | Tests, lint and security scans count only when they passed on this exact code |
| a human approval is missing, forged, expired, or signed for different content | An approval covers what the approver saw, nothing else |
| what an approval covers changed after it was signed | Approvals that cover code (develop, review, QA and security when a person operates them, and the final approval) are bound to the approved content. Change that content and they are stale and must be given again. A commit that only adds the approval files does not count as a change ([§2.4](protocol/governance/g1/README.md#24-caller-supplied-inputs)). Approvals of analysis and design cover their deliverable, the decisions, the policy, the risk and that stage's events, not code written later |
| too few votes remain after excluding contributors, or a reviewer reuses the developer ID | Nobody approves their own work: an approval from an account that contributed to the change is not counted. CI reports the pull request owner, everyone who pushed and the accounts linked to each commit. Reviewer and developer are compared by their declared IDs |
| a blocking question is still open | Agents ask; they do not guess on what matters |
| a change tries to weaken its own gate | The protected target branch supplies the policy. In the layered pilot, preflight also rejects proposals that violate a pinned parent |
| a returned stage was not reworked and resubmitted | A review return is not optional |

The final human approval is a floor: no policy can remove it.

## The building blocks

```mermaid
flowchart TB
    subgraph Company["Company (protected branch)"]
        P["Policy<br/>stages · personas · risk rules · approvers"]
        L["Parent layers<br/>organization → domain → project"]
    end
    subgraph Work["Pull request"]
        C["Change record<br/>deliverables · decisions · events"]
        K["Code"]
        AP["Signed approvals"]
    end
    subgraph CI["Trusted CI"]
        SUB["Subject<br/>commits · changed paths · author"]
        CH["Check results"]
    end
    P --> G
    L --> G
    C --> G
    K --> SUB
    AP --> G
    SUB --> G
    CH --> G
    G{{"aip gate check"}} -->|exit 0| OK([Merge allowed])
    G -->|exit 4| NO([Blocked, with reasons])
```

<details>
<summary><b>Personas</b> — more than a role prompt</summary>

A persona is an entry in the company's registry: its purpose, whether a person or an agent may fill it, the sources it must read, the tools it may use, and whom it escalates to. The reference policy ships six (tech lead, architect, developer, reviewer, QA, security). Add your own, such as a database administrator or a compliance officer, without changing any code.

</details>

<details>
<summary><b>Sources</b> — the company's knowledge, per persona</summary>

Each persona lists the sources it must consult (for example engineering standards in Confluence, work items in Jira or Azure DevOps). A stage records which source and which version it used. `templates/g1/mcp/` shows how to map sources to MCP servers, read-only and without credentials in the repository.

</details>

<details>
<summary><b>Decisions</b> — questions and assumptions on the record</summary>

An agent that is unsure records a **blocking question** (an open one blocks the merge; work that depends on it waits for a person's answer, which becomes binding when a person approves that stage's gate) or an **assumption** (work continues; the assumption is shown to the final approver). Both are bound into what approvers sign.

</details>

<details>
<summary><b>Lifecycle</b> — who holds what, and where the work stands</summary>

The change record carries a hash-chained event log: claim, handoff, release, submit, return, reopen. `aip gate status` shows each stage's state, its holder and the next legal steps, so a new session or a new person can continue without any chat history.

</details>

<details>
<summary><b>Signed approvals</b> — bound to exactly what was approved</summary>

An approval is an Ed25519 signature over the change, the gate, a digest of the approved content, the policy digest, a validity window and a required reason. `aip gate subject` prints a brief for the approver: computed risk, changed paths, decisions, check results.

</details>

## Quick start

In about five minutes you build one binary, run the gate on a complete example change, read why it blocks, then break a rule yourself and watch the gate name it.

**Requirements:** Git and Go 1.27.5. Nothing is downloaded: every dependency is vendored. There is no prebuilt binary yet. The snippets use a POSIX shell; on Windows, Git Bash works.

**1. Build the CLI**

```sh
git clone https://github.com/barisakdas/aip.git
cd aip
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off GOFLAGS= CGO_ENABLED=0
go build -mod=vendor -tags aip_verifier_only -o aip ./cmd/aip
./aip --help
```

The `export` line only keeps the build offline and repeatable: the local Go toolchain, no module proxy, no workspace. `aip_verifier_only` builds the read-only verifier: the commands that write a change record are disabled. On Windows, name the binary `aip.exe` (`-o aip.exe`) and use that name in the commands below; in PowerShell, set the variables with `$env:NAME = 'value'`. The checked, reproducible build is described in [docs/cli/build.md](docs/cli/build.md).

**2. Run the gate on the worked example**

[examples/g1-walkthrough/](examples/g1-walkthrough/) is one complete change: a company policy, six stage deliverables written by different agents and one person, the event log, the code, and what CI reports about it.

```sh
./aip gate check examples/g1-walkthrough/request.json
```

The command exits with code 4 and prints the verdict. An excerpt:

```text
aip gate check: blocked
risk: medium
gate g-analysis human blocked 0/1 GATE-APPROVALS-MISSING
gate g-design human blocked 0/1 GATE-APPROVALS-MISSING STG-DEPENDENCY-BLOCKED
gate g-develop auto blocked 0/0 STG-DEPENDENCY-BLOCKED
gate g-final human blocked 0/1 GATE-APPROVALS-MISSING
```

How to read it:

- `risk: medium` was computed from the changed paths, listed in the `path` rows.
- Each `gate` row is one gate: who operates it (`human` or `auto`), its state, approvals counted and required, and the reason codes.
- `GATE-APPROVALS-MISSING` means a person must sign this gate and nobody has. `STG-DEPENDENCY-BLOCKED` means an earlier stage is not through yet, so this one waits.
- Each `finding` row repeats one reason with the stage or file it is about.

The example ships without approvals because private keys are never committed. `blocked` is therefore the right answer here. `./aip gate status` on the same file shows where each stage stands and who may act next, and `./aip gate subject` prints the brief an approver reads before signing.

**3. Break a rule and watch the gate catch it**

Work on a copy, so the example stays intact.

```sh
cp -r examples/g1-walkthrough /tmp/aip-demo
echo "One more requirement." >> /tmp/aip-demo/head/.ai/changes/chg-0042/design.md
./aip gate check /tmp/aip-demo/request.json
```

The design was edited after it was submitted. The output gains one line:

```text
finding STG-DIGEST-MISMATCH stage=design ref=design.md
```

Now remove the analysis document, as an agent that skipped the analysis would leave it:

```sh
rm /tmp/aip-demo/head/.ai/changes/chg-0042/scope-and-impact.md
./aip gate check /tmp/aip-demo/request.json
```

```text
finding STG-DELIVERABLE-MISSING stage=analysis ref=scope-and-impact.md
```

**4. See a pass, and the other refusals**

The public test vectors run the same example through the gate many times, each time with one thing changed:

```sh
go run -mod=vendor ./scripts/g1-vectors -aip ./aip
```

Each line is one case. `PASS` means the gate gave the verdict the specification expects, and for most cases that verdict is a refusal. Three to look for:

- `agent-contribution` and `human-contribution` are complete, approved changes. The gate allows them.
- `contributor-self-approval` is a change whose approver is also one of its contributors. The gate does not count that approval and blocks the change.
- `invalid-signature` is a change with an approval whose signature does not verify. The gate blocks it.

The [vectors page](protocol/governance/g1/vectors/README.md) lists what the cases cover. To sign approvals yourself and take the example to `pass`, follow [step 5 of the walkthrough](examples/g1-walkthrough/README.md). It needs a development build (without `-tags aip_verifier_only`) and OpenSSL.

**5. Adopt it in your repository**

Follow the checklist in [templates/g1/README.md](templates/g1/README.md). In short:

1. Copy the reference policy to `.ai/standards/aip-governance.yaml` and edit personas, risk rules, checks and approvers.
2. Copy the agent adapters you need (`AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `GEMINI.md`) and the persona briefs.
3. Set up enforcement: branch protection, and a CI job the pull request author cannot change. That job must also tell the gate who contributed, through a [protected v2 identity collector](docs/governance/g1-enforcement.md#protected-identity-collectors) covering the owner, all pushers and both mapped commit roles. GitHub's shared Actions App alone is unsupported. The protected workflow, GitLab and Azure DevOps templates are experimental. So far this has been tried only in a synthetic pilot: [GitHub Free pilot results](docs/governance/g1-free-pilot.md).
4. Walk a first change through every stage.

## Commands

The verifier-only build disables experimental `change` writes. The read-only commands and dry runs are available.

| Command | What it does |
|---|---|
| `aip change init` | Starts the change record (`change.yaml`) for a new change |
| `aip change claim`, `submit`, `handoff`, `release`, `return`, `reopen` | Record a lifecycle event; `submit` also writes the stage entry and the deliverable digest. One writer at a time per change (lock file; `CHG-LOCKED` means run it again) |
| `aip change decision add`, `decision resolve` | Log and answer questions, assumptions and decisions |
| `aip change approve` | A human signs an approval with their own key and the file lands in `approvals/` (`--parent-policy` for policy layers) |
| `aip change repin` | After a policy change merged into the target branch: pins the record to the new policy and lists the approvals that must be signed again |
| `aip change convert --format json` | Moves a record that outgrew `change.yaml` (about 100 to 120 events and decisions) to `change.json`; one way |
| `aip change status`, `check` | `gate status` and `gate check` for the change, without writing a request file; without `--change` they use the only change in `.ai/changes/`, or with `--subject` the one the pull request adds |
| `aip gate status <request.json>` | Where the change stands: stage states, holders, next legal steps |
| `aip gate event <event-request.json>` | Produces the next lifecycle event to append to the change record |
| `aip gate subject <request.json>` | Digests and the approval brief a person reads before signing |
| `aip approval sign <sign-request.json>` | Signs an approval with the approver's own key |
| `aip gate check <request.json>` | The verdict: exit `0` pass, exit `4` blocked |
| `aip validate`, `aip resume check` | Structural validation of project and session documents |

Add `--json` before the command for machine-readable output. The CLI reads no network, runs no subprocess and writes no file, except that the `change` commands (not `gate`, not `change status` or `check`) write, and only under `.ai/changes/<changeId>/`.

## Project status

> [!IMPORTANT]
> AIP is a **draft**. Nothing here is a stable release or a conformance claim.

| Part | Status |
|---|---|
| Core contract design (the RFC and the architecture decision records, kept in the development repository) | Accepted |
| Governed change gate, G1 ([spec](protocol/governance/g1/README.md)) | **Proposed**: implemented and tested locally, not yet accepted as a contract |
| The CLI's command contract (revision `ic02-cli-4`) | Proposed revision, not yet accepted |
| G1 experimental preview ([scope](docs/governance/g1-preview.md), [command and platform matrix](docs/governance/g1-support-matrix.md)) | Draft, waiting for the project owner's decision. The matrix is Proposed and experimental |
| GitHub Free App profile | Synthetic pilot observed live merge and rejection. [Pilot evidence and scope](docs/governance/g1-free-pilot.md) |
| CI templates (GitHub, GitLab, Azure DevOps) | Written, **not yet run on a hosting service** |
| Core lifecycle commands (`claim`, `transition`, `handoff`, `status`, `next`) | Reserved, not implemented |
| Installer, signed releases | None |

**Limits you should know before relying on it:**

- The gate checks that rules were followed. It does not judge whether an analysis or a design is good.
- Enforcement needs branch protection and a CI job the pull request author cannot change. Without them the gate is advice.
- A signature proves possession of a key, not the identity of a person. Key custody is the company's responsibility.
- Lifecycle events are declared by the author of the pull request. They are tamper-evident after approval, not proof of who acted. Before the approvals that bind them, the author can rewrite the whole log consistently, for example backdate every event.
- Agent IDs are declarations. A single agent can claim both roles. Account exclusions and signatures cannot establish process isolation.
- Source citations record declared use. The gate cannot verify access or permission enforcement.
- The pilot integration is fixed to one pilot repository. No reusable GitHub integration is promised.
- The pilot rejects single-parent commits that GitHub's web editor attributes to `web-flow`. Only a verified two-parent web merge is allowed. See the [G1 preview](docs/governance/g1-preview.md#known-limits-of-the-pilot-integration).

The requirement-by-requirement verification records are internal and are not part of this distribution; the [threat model](docs/governance/g1-threat-model.md) states what the evidence does and does not show.

## Vision

Software teams will keep changing agents. Companies should not have to rewrite their engineering rules each time, or trust that a tool's instruction file was read.

AIP aims to be the layer that stays the same:

- **Standards in layers**: organization, domain, project, repository. A lower layer may tighten a rule, never loosen it.
- **Personas as an open registry** that a company extends to match how it really works.
- **Company knowledge reachable by any agent** through declared, read-only sources.
- **Speed where risk is low, people where it is high**, with no stage ever removed.
- **Evidence a machine can check**, kept apart from judgment a person must give.
- **An implementation-independent specification** with a conformance suite, so other tools can implement AIP and prove it.

Open work includes deployment qualification, interoperability across independent implementations, authenticated lifecycle events, live source integrations and signed releases.

## Documentation

| Document | Purpose |
|---|---|
| [G1 specification](protocol/governance/g1/README.md) | The gate's rules, documents, digests and scenarios |
| [Adoption checklist](templates/g1/README.md) | Templates and the steps to install them |
| [Enforcement guide](docs/governance/g1-enforcement.md) | Trust boundary, CI setup, threat table |
| [Speed and risk](docs/governance/g1-speed-and-risk.md) | How tiers trade machine checks for human gates |
| [Walkthrough](examples/g1-walkthrough/) | One complete change, end to end |
| [Build and test](docs/cli/build.md) | Reproducible build of the CLI |
| [Changelog](CHANGELOG.md) and [versioning](docs/VERSIONING.md) | What changed, and what a version number does and does not promise |
| [Implementer guide](docs/governance/g1-implementer-guide.md) and [test vectors](protocol/governance/g1/vectors/README.md) | For writing another implementation and comparing its verdicts |
| [Threat model](docs/governance/g1-threat-model.md) | What the gate defends against, and what it cannot |
| [Preview scope](docs/governance/g1-preview.md) and [support matrix](docs/governance/g1-support-matrix.md) | What this preview covers, per command and platform |
| [GitHub Free pilot](docs/governance/g1-free-pilot.md) | What the synthetic pilot showed |
| [License decision, ADR-024](docs/adrs/AIP-ADR-024.md) | Why Apache-2.0 |

**Not in this distribution.** The RFC draft, the core contract, the other architecture decision records, the roadmap, the backlog and the internal decision and verification records stay in the development repository. This distribution holds the G1 gate: its specification, the reference CLI, the tests, the templates and the documents above. [What was selected and why](scripts/release/snapshot-scope.md) lists each exclusion. Work on the wider core protocol continues under its own plan, and nothing outside G1 is claimed here.

## Principles

- Keep project standards canonical and independent of agents or providers.
- Define observable requirements before implementation.
- Require current, admissible tool evidence for objective checks.
- Keep human authorization separate from technical verification.
- Preserve task state, decisions and evidence across sessions.
- Use a portable, local-first Core without mandatory cloud services or AI SDKs.

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Do not include secrets, private transcripts or third-party proprietary material.

## License

AIP is licensed under the [Apache License 2.0](LICENSE); see [NOTICE](NOTICE) for the copyright line and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the dependencies. [ADR-024](docs/adrs/AIP-ADR-024.md) selected the license; the owner's statement of rights is an internal decision record (IC-13) and is not part of this distribution. The project names and any claim of AIP conformance are not licensed.

A license is not a release: governance, signing, versioning and the support promise remain open under that record, and no stable version is claimed.
