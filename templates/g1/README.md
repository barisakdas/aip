# AIP G1 templates

Status: **candidate templates, not an Accepted AIP contract.** They follow the Proposed G1 spec in `protocol/governance/g1/README.md`.

The examples using local write commands require the experimental development build. For a verifier-only setup, see the manual workflow in [change/README.md](change/README.md). The GitHub template requires the authenticated collector described in the [enforcement guide](../../docs/governance/g1-enforcement.md). The separate GitHub Free App pilot has its own [results and limits](../../docs/governance/g1-free-pilot.md).

AIP governs software changes whichever AI agent or human does the work. Enforcement happens at merge in `aip gate check`. Adapters and persona briefs only make agents cooperate early; they are never the enforcement.

## Contents

| Path | What it is |
|---|---|
| `policy/aip-governance.yaml` | Reference company policy (`g1-policy-1`) to copy and edit |
| `adapters/` | Thin agent instruction files: `AGENTS.md`, `CLAUDE.md`, `copilot-instructions.md`, `GEMINI.md` |
| `personas/` | One brief per persona plus a README on the open persona registry |
| `change/` | Change record skeleton (`change.yaml`) and layout notes |
| `github/`, `gitlab/`, `azure/` | CI gate templates (see `docs/governance/g1-enforcement.md`). GitHub has two files: `aip-checks.yml` (`pull_request`, runs the tests on PR code, no secrets) and `aip-gate.yml` (`pull_request_target`, never executes PR code, reads the check conclusions for the exact head SHA) |
| `mcp/` | How to map policy `sources[]` to MCP servers (Confluence, Jira, Azure DevOps, GitLab, GitHub) plus a generic `mcp-servers.example.json`; read-only, no credentials |
| `gitattributes.example` | Pins `eol=lf` for governed files; copy to `.gitattributes` first (see Adopt, line endings) |
| `ci/` | `make-subject.sh`/`.ps1` (subject incl. the required `--actor`/`-Actor` platform identities, output field `actors`, and the per-commit `commits` list) and `make-checks.sh`/`.ps1` |

Background: `docs/governance/g1-speed-and-risk.md`.

## Adopt AIP G1 in a repository

**Line endings first.** Copy `gitattributes.example` to `.gitattributes` and commit it before the first commit of any governed file. With Git's Windows default `core.autocrlf=true`, governed files sit in your working tree with CRLF while CI reads LF, and the `change` commands hash the working tree. What then happens in CI (reproduced on a scratch repository):

- always: `CHG-POLICY-STALE` (`change init` pinned the digest of the CRLF policy) and, for every approval signed on that checkout, the notice `AUTH-STALE-POLICY`;
- only if a deliverable had CRLF in the working tree when it was submitted (an editor that writes CRLF, or a fresh clone): `STG-DIGEST-MISMATCH` for that stage (and `AUTH-STALE-SUBJECT` for gates bound to it);
- only if you computed an adapter's digest line from the local CRLF policy: `ADP-STALE`.

**Repair when governed files were already committed** (commit or stash your own work first). `git add --renormalize .` alone is not enough: it rewrites the index, not your working tree, and with `core.autocrlf=true` the committed blobs are usually LF already, so it changes nothing. The steps that work, in Git Bash:

```sh
git add .gitattributes && git commit -m "Pin LF for governed files"
git add --renormalize . && git commit -m "Normalize line endings"    # only needed if CRLF was committed; "nothing to commit" is fine
paths=".ai AGENTS.md CLAUDE.md GEMINI.md .github/copilot-instructions.md"
git ls-files -z -- $paths | xargs -0 rm -f --                          # delete the CRLF working copies ...
git ls-files -z --deleted -- $paths | xargs -0 git checkout --         # ... and check them out again, now LF
sha256sum .ai/standards/aip-governance.yaml                            # the digest CI computes
```

(`git checkout HEAD -- .ai` does not rewrite files git considers unchanged.) Then: set `policy: sha256:` in each open `change.yaml` to that digest by hand (the record stays valid; the next `change` command rewrites it canonically) and the `aip-policy-digest` line of each adapter; a stage reported `STG-DIGEST-MISMATCH` is redone with `aip change reopen`, `claim` and `submit`; every approval signed on the CRLF checkout is signed again.

**Ignore the lock and temporary files.** Add to `.gitignore`:

```gitignore
.ai/changes/*/.change.lock
.ai/changes/**/.*.tmp-*
```

The experimental change commands take an OS lock on the persistent `.change.lock` file. Keep it ignored and in place. Temporary files after an interrupted write can make the working tree dirty (`SUBJ-DIRTY`); do not commit them.

1. Copy `policy/aip-governance.yaml` to `.ai/standards/aip-governance.yaml`; set `policyId`, `revision`, personas, risk rules and checks to fit your company.
2. Replace the placeholder approver keys and ids with real Ed25519 public keys of real humans; give them the roles each gate needs. Each approver generates their own key pair on their own machine (OpenSSL 3, Git Bash or any POSIX shell; keep the key directory outside every repository):

   ```sh
   mkdir -p ~/aip-keys
   openssl genpkey -algorithm ed25519 -out ~/aip-keys/approver-one.pem
   openssl pkey -in ~/aip-keys/approver-one.pem -pubout -outform DER | tail -c 32 | base64
   ```

   The last command prints the 44-character base64 **public** key. Send only that to the policy owner, who puts it in `approvers[].keys[].publicKey` of the policy (`algorithm: ed25519`). The `.pem` file is the private key: it never enters the repository, an agent session or a CI runner, and it is used only by `aip change approve` (`--key`) or `aip approval sign` (`keyFile`) on the approver's own device. One key value may appear once in the policy.
3. Copy the adapters to the paths listed under `adapters` in the policy (`AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `GEMINI.md`). Keep only those you need.
4. Set the `aip-policy-digest` line in each adapter to the SHA-256 of the policy file (`sha256sum .ai/standards/aip-governance.yaml`, on an LF checkout). **Every later policy change** goes in one pull request that carries the policy and its adapters together; the gate judges that pull request by the policy of the target branch and requires the adapters to carry the digest of the policy file in the pull request (spec §5 step 9):

   ```sh
   git show origin/main:.ai/standards/aip-governance.yaml > ../base-policy.yaml   # the policy that judges this PR, outside the repository
   aip change init --change chg-policy-7 --title "Policy revision 7" --requester human:<id> --policy ../base-policy.yaml
   # edit .ai/standards/aip-governance.yaml (raise revision); then, in the same pull request:
   sha256sum .ai/standards/aip-governance.yaml                                     # write this value into every adapter's aip-policy-digest line
   aip change status --change chg-policy-7 --policy ../base-policy.yaml            # add --policy ../base-policy.yaml to every change command of this PR
   ```

   The change record pins the base policy (otherwise `CHG-POLICY-STALE`); approvals carry the base policy digest; the pull request is `high` risk and its final gate needs a policy owner (`GATE-POLICY-OWNER-MISSING`). Adapters left at the old digest give `ADP-STALE detail=head-policy`. After the merge, new pull requests use the new protected policy. Open changes pinned to the old policy need updated pins, adapters and fresh approvals. Use the [policy update steps](change/README.md#open-pull-requests-after-a-policy-change) for your build and hosting profile. A governed policy transition was outside the GitHub Free App pilot.

5. Copy `personas/` to `.ai/personas/` and adapt the briefs.
6. Add the CI gate from `github/`, `gitlab/` or `azure/`. The job must read the policy from the protected target branch and supply the subject and check results. See `docs/governance/g1-enforcement.md`. **One CI job per policy check id, with the same id.** The templates ship one placeholder job for each check of the reference policy (`unit-tests`, `lint`, `sast`, `dependency-scan`); each fails (`echo` and `exit 1`) until you replace its `TODO(company)` command with your real one. If you change `checks:` in the policy, add or remove the matching jobs and the id list (`CHECK_IDS` on GitHub) in the same pull request; a required check without a job is `CHK-MISSING`.
7. Protect the target branch: require the gate job, require pull requests, restrict direct pushes, and restrict who may change `.ai/standards/` and the CI files.
8. Keep approver private keys off agents and CI runners; approvers sign locally.
9. Create the first change with `aip change init --change <changeId> --title "..." --requester human:<id>`; it writes `.ai/changes/<changeId>/change.yaml` from the policy (the digest included). The skeleton `change/change.yaml` is only the by-hand fallback. `change/README.md` starts with "The short way" and keeps the manual `request.json` route for the case where you cannot run `aip change`.
10. Adopt the lifecycle: agents and people run `aip change status` before each stage, then `aip change claim` and `aip change submit --deliverable <file>` (they write the events, the stage entry and the digests; nobody edits `events:` by hand), and `aip change return --target <stage> --reason "..."` when a review finds a problem. The adapters and persona briefs already say so; optionally enable the commented `lifecycle` block in the policy (the CI checkouts need full history for `commits`). Check support first: `aip --json version` must show `"cliContract":"ic02-cli-4"` or later, and `aip gate check` on the edited policy must not report a schema finding. CI keeps using `aip gate check <request.json>`.
11. Complete the deliverables in order and log decisions with `aip change decision add` and `aip change decision resolve`. An existing contributor opens the pull request. For tree-bound gates such as `g-review` and `g-final`, use CI’s `subject.json` and `checks.json` after the last lifecycle event and the last code commit to avoid stale approvals (`AUTH-STALE-SUBJECT`). For each human gate, the approver only signs with `aip change approve`, keeping the `--key` file outside the repository. The approver gives the signed file from `approvals/` to an existing contributor to this change. That contributor commits the file unchanged and pushes the commit. Run `aip change check` and confirm that CI passes on the new head. See [Order of the last steps](change/README.md#order-of-the-last-steps).
12. Optional policy layers: to inherit organization or domain policies, enable the commented `parentPolicies` block in the CI gate template. See "Policy layers" in `docs/governance/g1-enforcement.md`.


Install `ci/make-platform-actors.mjs` and a protected v2 collector for every profile. GitHub also needs `ci/make-github-actors.mjs`. Require the authenticated PR or MR owner, all authenticated senders and both platform account mappings per commit. Missing coverage stops the gate. GitLab and Azure remain experimental and NOT_RUN. See the [enforcement guide](../../docs/governance/g1-enforcement.md#protected-identity-collectors).
