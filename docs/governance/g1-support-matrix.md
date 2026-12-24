Proposed · experimental · no owner disposition recorded

# G1 preview: command and platform matrix

This page states what each build of the `aip` CLI does, derived from the code on `aip/v1-gov-slice`. It is a description of behaviour, not a support commitment: the [G1 preview](g1-preview.md) is still a draft pending owner disposition, and nothing here is accepted, released or supported. Where this page and the code disagree, the code wins and this page is wrong.

## Reading the table

| Cell | Meaning |
|---|---|
| **evaluate** | supported-for-evaluation. The command reads only supplied inputs and writes no file. The [qualification record](../../scripts/release/snapshot-scope.md#scope-21) (`.ai/verification/governed/g1/2026-12-20-qualification.md`) lists the Go test suites that run in each build. The cells themselves are derived from the code. |
| **experimental** | Implemented and tested locally, but it writes the change record or reads a signing key file. Treat its output as a draft to review. |
| **refused** | The build rejects the command. The finding code and exit status are given. |
| **unavailable (exit 3)** | The command token is reserved and not implemented. The CLI prints `command_unavailable` to stderr and exits 3. |

The evaluate and experimental split is this page's own classification, made from what each command does. No owner decision assigns it.

## Build modes

| Mode | How it is built | What differs |
|---|---|---|
| **default** | `go build -mod=vendor ./cmd/aip` | Change authoring on (`internal/cli/authoring_default.go:1,5`). |
| **`pilot_git`** | the same build with `-tags pilot_git` | No behavioural difference. The tag only selects `internal/e2e/pilot_git_test.go:1` and the CI step at `.github/workflows/ci.yml:92-94`. No non-test Go file carries it. Go records `-tags` in build information, so the binary bytes and digests can still differ from a default build. |
| **`aip_verifier_only`** | `-tags aip_verifier_only` | Change authoring off (`internal/cli/authoring_verifier.go:1,5`). Writing `change` commands are refused (`internal/cli/change.go:123-127`). |
| **operator bundle** | `scripts/g1-hosted-preflight/live-run/Build-PilotBundle.ps1`, Windows amd64 and Go 1.27.5 only (`:80,102`) | Builds two binaries: `aip-verifier.exe` with `-tags aip_verifier_only` (`:106`) and `aip-approver.exe` with no tag (`:110`). `aip-approver.exe` is the default feature set built with `-trimpath -buildvcs=false -ldflags=-buildid=` (`:105`). |

## Commands by build

Evidence level: the cells are read from the code, and the refusal cells are also pinned by tests. Since commit `aac22d3` the `aip_verifier_only` build is tested, not only built and vetted. `internal/cli/change_verifier_test.go` (`TestVerifierRefusesEveryChangeWrite` and four more) and `internal/e2e/verifier_test.go` (`TestVerifierBuildRefusesAuthoringButVerifiesTheHandWrittenRecord`) assert `CHG-AUTHORING-DISABLED`, exit 4 and no write for all 12 writing subcommands, and that `--dry-run`, `approval sign` and the read-only commands still work. The 2026-12-20 qualification record predates this and says otherwise; it is historical.

Every `change` row below that says "refused" refuses the write only. The same subcommand with `--dry-run` plans the write and stores nothing (`internal/cli/change.go:123` guards on `!dry`), so it stays experimental. `--dry-run` is not a flag of `change status` or `change check` (`internal/cli/parse.go:37-38`).

| Command | default | `pilot_git` | `aip_verifier_only` | bundle `aip-verifier.exe` | bundle `aip-approver.exe` | Source |
|---|---|---|---|---|---|---|
| `help`, `--help`, `help <topic>`, `<command> --help` | evaluate | evaluate | evaluate | evaluate | evaluate | `internal/cli/parse.go:227-231,241-251`; `render.go:143-166`. The help text is the same in every build and lists `change` writes even where they are refused (`render.go:12,15-30`). |
| `version` | evaluate | evaluate | evaluate | evaluate | evaluate | `parse.go:232-233`; `render.go:140-142`. Prints `aip dev-scaffold` with coverage `scaffold-only`. It makes no compatibility claim. |
| `validate <file.md\|.yaml\|.yml>` | evaluate | evaluate | evaluate | evaluate | evaluate | `parse.go:256-263`; `commands.go:49-65`. Structural-only. |
| `validate --project` | evaluate | evaluate | evaluate | evaluate | evaluate | `parse.go:259-260`; `project.go:570`. Structural-only, references not resolved. |
| `validate --project --references` (**Proposed** candidate, IC-02 revision 5) | evaluate | evaluate | evaluate | evaluate | evaluate | `parse.go:271-274,291-294`; `references.go:24,53`. No build tag gates it, so every build behaves the same. Runs `validate --project`, then checks duplicate IDs, story dependencies, local paths and `requiredChecks` families; issue references stay `not_resolved`. Envelope `cliContract` is `ic02-cli-5`, coverage `structural-and-references`. Exit 0 when consistent, 4 `validation_failed` otherwise. Reads only, writes no file. Without the flag, `validate --project` output is unchanged. Internal proposal: `.ai/decisions/IC-02-revision-5-validate-references-proposal.md`. |
| `resume check <snapshot.json>` | evaluate | evaluate | evaluate | evaluate | evaluate | `parse.go:266-272`; `commands.go:123-130`. `authorized` is always `false`. |
| `gate check <request.json>` | evaluate | evaluate | evaluate | evaluate | evaluate | `parse.go:174-176,274-280`; `render.go:186-191`. Exit 0 pass, 4 blocked. |
| `gate subject <request.json>` | evaluate | evaluate | evaluate | evaluate | evaluate | `parse.go:174-176`; `render.go:192-197`. |
| `gate status <request.json>` | evaluate | evaluate | evaluate | evaluate | evaluate | `parse.go:174-176`; `render.go:198-203`. |
| `gate event <event-request.json>` | evaluate | evaluate | evaluate | evaluate | evaluate | `parse.go:174-176`; `render.go:204-209`. Prints the event, writes nothing. |
| `approval sign <sign-request.json>` | experimental | experimental | experimental | experimental | experimental | `parse.go:175,274-280`; `render.go:210-215`; `internal/g1/gate.go:158`. Reads the key file the request names. No build tag disables it (`changeAuthoringEnabled` is read only at `change.go:124`). Human tool. |
| `change init` | experimental | experimental | refused `CHG-AUTHORING-DISABLED` (exit 4) | refused `CHG-AUTHORING-DISABLED` (exit 4) | experimental | `parse.go:24`; `change.go:123-127,140-145` |
| `change claim`, `submit`, `handoff`, `release`, `return`, `reopen` | experimental | experimental | refused `CHG-AUTHORING-DISABLED` (exit 4) | refused `CHG-AUTHORING-DISABLED` (exit 4) | experimental | `parse.go:25-30`; `change.go:123-127,146-149` |
| `change decision add`, `decision resolve` | experimental | experimental | refused `CHG-AUTHORING-DISABLED` (exit 4) | refused `CHG-AUTHORING-DISABLED` (exit 4) | experimental | `parse.go:31-32`; `change.go:123-127,154-157` |
| `change approve` | experimental | experimental | refused `CHG-AUTHORING-DISABLED` (exit 4) | refused `CHG-AUTHORING-DISABLED` (exit 4) | experimental | `parse.go:33-34`; `change.go:123-127,158-168`. Reads the key file, which must lie outside the repository. |
| `change repin` | experimental | experimental | refused `CHG-AUTHORING-DISABLED` (exit 4) | refused `CHG-AUTHORING-DISABLED` (exit 4) | experimental | `parse.go:36`; `change.go:123-127,152-153` |
| `change convert` | experimental | experimental | refused `CHG-AUTHORING-DISABLED` (exit 4) | refused `CHG-AUTHORING-DISABLED` (exit 4) | experimental | `parse.go:35`; `change.go:123-127,150-151`. One way: yaml to json. |
| `change status` | evaluate | evaluate | evaluate | evaluate | evaluate | `parse.go:37`; `change.go:73-100`. Read-only. It runs before the authoring guard. |
| `change check` | evaluate | evaluate | evaluate | evaluate | evaluate | `parse.go:38`; `change.go:73-120`. Read-only. |
| Core `init`, `status`, `next`, `claim`, `transition`, `verify`, `handoff` as the sole token (also `help <token>`) | unavailable (exit 3) | unavailable (exit 3) | unavailable (exit 3) | unavailable (exit 3) | unavailable (exit 3) | `parse.go:165-171,235-237,248-249`; `render.go:133-134`. These are not the `change` subcommands of the same name. G1 change events never advance a Core task. |

File names without a directory in the Source column are in `internal/cli/`.

Other invocations exit 2 (`invalid_invocation`, `parse.go:194-214`). Exits 0 and 4 write stdout. Exits 1, 2 and 3 write stderr (`run.go:90-108`).

## Tested platforms

Source: the 2026-12-22 production-readiness record (`.ai/analyses/2026-12-22-aip-fable-production-pass.md`, §4 and §8) and the Linux qualification record (`.ai/verification/governed/g1/linux-qualification-2026-12-22.md`). Its numbers belong to commit `48bff53` (Linux) and the tree before `f7ef90a` (Windows Node count). The older 2026-12-20 record (`.ai/verification/governed/g1/2026-12-20-qualification.md`) is historical. These internal records are outside the public snapshot. All runs were local and offline and used synthetic identities. Counts drift with every commit, so this page does not repeat them. Read them from the record, and re-run before citing.

| Platform | Result in the record | Not covered |
|---|---|---|
| **Windows amd64** (Go 1.27.5, Node 24, PowerShell 7, Git 2.51.2) | Full. `go vet` in all three build modes, `gofmt`, `go test` with the default, `pilot_git` and `aip_verifier_only` tags, the 135 public vectors in normal and `-strict` mode, the independent Node oracle, the Node test suite and the three mutation scripts. The operator bundle script builds and its package test runs here only. `aip_verifier_only` verifier SHA-256 at `47586ea`: `0e3903eb47f7ecd62908d7ab592f51467921f46b34dc54eaedb02ea9565ae139` (`-trimpath -buildvcs=false`). | Live GitHub cases, hosted CI and independent operator runs are `not_run`. |
| **Linux amd64** (Docker, Go 1.27.5, Git 2.47.3, `overlayfs`, no network) | Qualified locally in Docker, not on a hosted runner. Same Go, vector, oracle and Node checks as Windows, with the four Windows-specific Node cases skipping themselves. Verifier SHA-256 at `47586ea`: `abbb93c3b6323bcfc14c7a0af92ccf7ed0ecc910de3d5c8e55d0b27eee94f752`. | Git older than 2.47 fails (`--no-lazy-fetch`, seen on 2.39.5). `f7ef90a` and later were not run on Linux. The bundle script needs Windows. ZIP equality across platforms is not claimed. |
| **macOS** | Not tested. Not advertised. | Everything. |

The two digests belong to one build each (platform, tag, flags and commit). A different Go build, flag set or commit changes them, and this page promises neither. Hosted CI (`.github/workflows/ci.yml`) has never run on GitHub from this branch. No other platform or architecture appears in the records.

## Limits that apply to every cell

- A local gate pass is never authority. Enforcement needs a protected host and a trusted publisher. See [enforcement](g1-enforcement.md) and the [threat model](g1-threat-model.md).
- The pilot integration is fixed to one pilot repository. No reusable GitHub integration is promised.
- The pilot rejects single-parent commits that GitHub's web editor attributes to `web-flow`.
- The verifier digests above belong to one Windows and one Linux build of `aip_verifier_only` at one commit. The earlier `d811cce1…e732` is superseded: two bug fixes and the `--references` code changed the binary on purpose. This page does not promise a digest for any other build.
