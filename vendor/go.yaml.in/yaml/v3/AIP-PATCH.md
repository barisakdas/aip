# AIP vendored copy of go.yaml.in/yaml/v3 (patched)

This directory is `go.yaml.in/yaml/v3` **v3.0.5** plus one AIP patch. It is used only by
`internal/structural`, through a `replace` directive in that module's `go.mod`.

## Provenance

| Item | Value |
|---|---|
| Upstream module | `go.yaml.in/yaml/v3` v3.0.5 |
| Module hash (`go.sum`, verified against sum.golang.org at download) | `h1:N6y/pJk8buWs9NY5ERU2HSMfm+IuD/OtfdAnq6kESPw=` |
| Module zip SHA-256 | `f2d70caa35f66283aec58b889af8c5f07c374c5934be27a738c1215263e19205` |
| Upstream `scannerc.go` SHA-256 | `a850fdd79a89f1475c7db3b685af057001ad871390770bf1c90aa808955df084` |
| Patched `scannerc.go` SHA-256 | `0e5c00ebd328bb2906696063e3a7dae0fd783520b146fdde6e4d61f1aeb63f65` |
| Licenses | `LICENSE` (MIT and Apache-2.0) and `NOTICE`, kept unchanged |

Every file is byte-identical to the module zip except:
- `scannerc.go`, which carries the patch
- the added files `AIP-PATCH.md`, `AIP-PATCH.diff` and `aip_tab_test.go`

## Patch

[`AIP-PATCH.diff`](AIP-PATCH.diff) is the complete change: one hunk in `yaml_parser_scan_block_scalar_breaks`.

**What it fixes.** The upstream scanner rejects a TAB that begins the first content line of a block scalar while the indentation is still auto-detected, for example `scope: |` followed by `"  \ta"`. YAML 1.2 (§8.1.1.1) makes that TAB content. See yaml/go-yaml#383.

**How.** A TAB is accepted only when it sits exactly at the indentation this line would set: `max(max_indent, parent+1, 1)`. Every other TAB position keeps the original error and message.

The input bytes are never rewritten.

**Verification.** See [the scanner patch](AIP-PATCH.diff):
- the upstream test suite, 705/705 on both copies
- `aip_tab_test.go`
- a 178,986-input base/patched differential

**Exit.** When an upstream release contains the fix, rerun the same tests. Drop this copy only if every result matches.

AIP's own D3c rule (a raw TAB only inside quoted or block scalars) is enforced in `internal/structural`, not here.
