# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). G1 has an experimental draft. See [docs/VERSIONING.md](docs/VERSIONING.md) for what a version number will and will not promise.

## [Unreleased]

### G1 preview preparation

- The Windows pilot includes a separate operator ZIP, approval binary and guide. Treat prior synthetic results as historical. Rebuild and independently verify all three before a new run.
- F-8 and F-9 require complete mapped identities and linked GitHub emails. The shared Actions App alone is unsupported. [Threat model](docs/governance/g1-threat-model.md) covers persistent green checks, agent access, declarative roles and source citations. A PR author can delete a signed refusal. Independent retention still needs operator enforcement.
- **Live K-1–K-8 and additional cases — not_run.** Pending evidence URL and owner disposition.

### Changed

- A change record that holds invalid UTF-8 is now refused with `CHG-RECORD-INVALID` instead of being stored with U+FFFD in its place.
- On Windows, a path segment that ends in a dot or a space (`design.md.`) is now refused, because Windows would open `design.md` instead.
- The G1 public vectors grew from 17 to 135 cases (50 of the 51 mandatory scenarios), with an independent Node oracle that reaches every expectation without running the Go verifier, and a [G1 implementer guide](docs/governance/g1-implementer-guide.md).
- New **Proposed** command `aip validate --project --references`: duplicate IDs, missing or cyclic story dependencies, path-rule violations and `requiredChecks` families. Without the flag the output is unchanged.
- The verifier-only build (`-tags aip_verifier_only`) is now tested: every `change` write subcommand is proven to be refused with `CHG-AUTHORING-DISABLED` and to write nothing. Before this, the tag was only built and vetted.
- Pilot bridge: the inventory of retained rejections is carried as a custodian-signed, numbered token checked against a high-water mark, with a lock per pull request; the inventory facts (sequence, digest, key fingerprint, first-inventory flag) appear in the check output; small-order custodian Ed25519 keys are refused. The Go verifier now refuses them for approver keys as well: an approval under a small-order key (which includes the all-zero placeholder key of the policy template) is the notice `AUTH-MALFORMED-KEY` and never counts. Before this, such an approval could be forged without a private key. Other open points are in the internal 2026-12-22 record (`.ai/analyses/2026-12-22-aip-fable-production-pass.md`, outside the public snapshot).
- The `aip_verifier_only` build digest changed because of the fixes above; the previous digest `d811cce1…e732` is superseded.
- Linux amd64 was qualified locally in Docker on 2026-12-22 (internal record `.ai/verification/governed/g1/linux-qualification-2026-12-22.md`). macOS has not been run, and neither platform has run on hosted CI.

### Security

- **F-8 — approval of imported work.** A push-only collector can miss an approver whose commit another account submitted. The proposed G1 merge profile now requires the owner, all authenticated pushers and both platform-linked accounts for every commit. Incomplete evidence stops the gate. Attribution adds exclusions and cannot prove authorship.
- **Migration required.** Replace the protected collector, workflow and actor helpers together. Install `make-platform-actors.mjs` and, on GitHub, `make-github-actors.mjs`. Regenerate v2 evidence for each open change and rerun the gate before merging. V1 receipts cannot be reused. GitLab and Azure remain experimental and NOT_RUN. See the [collector contract](docs/governance/g1-enforcement.md#protected-identity-collectors).
- **Approval delivery.** Give the signed approval bytes to an existing contributor to the change. That contributor must commit them unchanged and push the commit. Approvers who author, commit or push their own approvals become contributors and their approvals no longer count.
- **GitHub compatibility.** The gate stops on bot commits, author or committer emails that GitHub cannot map to accounts, and single-parent web editor commits with `web-flow` as committer. The pilot allows `web-flow` only as the committer of a verified two-parent merge. Use linked accounts for both commit roles and check the mappings before requesting approval.

G1 remains a **Proposed candidate**. A dedicated GitHub Free App pilot observed live merges and rejections using synthetic cases. Its results apply to that pilot profile. [Pilot results](docs/governance/g1-free-pilot.md)

### Added

- **G1 governed change gate** (candidate): `aip gate check` decides at merge whether a change followed the company policy: every stage and deliverable present, required checks passed on the exact head, human approvals signed with Ed25519 keys from the trusted policy and bound to what they cover, separation of duties, open blocking questions, a computed risk tier that the author can raise but not lower, policy layers (organization, domain, project) that may tighten but never loosen, and a final human approval that no policy can remove. `aip gate subject` prints what an approver signs and a brief to read first; `aip approval sign` signs it.
- **Change lifecycle**: a hash-chained event log in the change record (claim, handoff, release, submit, return, reopen), replayed by the gate; `aip gate status` shows each stage's state, holder and next legal steps, so a new session can resume without chat history; returns and the proof of order (code after design) are evaluated.
- **`aip change` commands** that write the change record so nobody edits YAML, events or digests by hand: `init`, `claim`, `submit`, `handoff`, `release`, `return`, `reopen`, `decision add`, `decision resolve`, `approve` (a human signs with their own key, kept outside the repository), `repin` (after a policy change merged into the target branch), `convert --format json` (for a record that outgrew `change.yaml`), and the read-only `status` and `check`. One writer at a time per change (lock file), atomic writes, `--dry-run`, and refusals with hints that say what to do.
- **Templates**: a reference company policy, agent adapters (`AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `GEMINI.md`), six persona briefs, a change record skeleton, CI gate templates for GitHub, GitLab and Azure DevOps with subject and check helpers (`make-subject`, `make-checks`, POSIX shell and PowerShell), an MCP source mapping guide and a `.gitattributes` example.
- **Worked example** `examples/g1-walkthrough/`: one complete change with its expected verdict.
- **License**: Apache License 2.0 (`LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`), contribution and security policies, a code of conduct, issue and pull request templates, and a CI workflow for this repository (tests, vet, gofmt on Linux and Windows; not yet run on GitHub).

### Known limits

- The CI templates and this repository's own CI workflow have not been run on a hosting service.
- The test suite has been run locally on Windows and, in Docker, on Linux amd64 (Git 2.47 or newer needed). It has not been run on macOS or on a hosted runner, so the first hosted CI results may expose failures.
- Lifecycle events and agent ids are declared by the author of the change; see the limits in the README.
