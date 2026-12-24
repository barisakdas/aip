# G1 public preview vectors

These candidate vectors exercise the [G1 specification](../README.md) through the public CLI. They use synthetic Git and CI records. They demonstrate verifier behavior for supplied inputs and do not qualify a hosting deployment.

Build and run from the repository root:

```sh
go build -mod=vendor -tags aip_verifier_only -o aip ./cmd/aip
go run -mod=vendor ./scripts/g1-vectors -aip ./aip
```

On Windows, use `aip.exe` for the output and verifier paths. The runner copies the [walkthrough](../../../../examples/g1-walkthrough) to scratch storage, overlays the frozen files named by [suite.json](suite.json), and invokes `aip --json gate check request.json`. A null overlay removes a base file for that case. It checks exit status, the CLI token, the result and the specified findings or notices. Cases with expected gate digests also invoke `aip --json gate subject request.json`. Negative cases declare the findings needed to distinguish the rule being tested and may produce additional dependent-stage findings.

The suite includes positive human and AI contributions, schema selection and validation, signature and approval controls, stale inputs, required checks, policy hierarchy, lifecycle history, and a strict sequencing quorum. The strict controls differ in timing evidence while keeping sufficient final approval evidence. They therefore distinguish the chronology rule from an ordinary missing-approval rejection.

[Canonical frames](canonical-frames.json) contain the input fields and exact bytes in base64 for an event, a gate subject and an approval statement, with expected SHA-256 digests or a public key and Ed25519 signature. These fixed answers were computed from the stated byte formats and standard cryptographic primitives outside the AIP implementation. All signing material is fixture-only. The suite ships public keys and signed records and does not need a signing key at run time.

For another implementation, use the same walkthrough and overlays, compare the declared case outcomes, and use the canonical frames to test encoding and cryptography without the reference verifier.

## Optional exact comparison

Append `-strict` to the runner command to compare the complete JSON envelopes for every check and each requested subject against [frozen reference output](strict-results.json). This includes all dependent findings, notices, metadata and array order. Object order and spacing are ignored. These are regression examples captured from the reference CLI, not an independent oracle: the lines of the first 17 cases were captured at `7947522`, and the lines of the added cases (inserted before them) with `-record` from the reference CLI at `4633da2` after their normal-mode expectations passed. Normal mode compares only the declared expectations. The runner uses only Go's standard library.

## Added vectors

Cases 18 onwards (118) cover the mandatory negative scenarios of [§10](../README.md#10-mandatory-negative-scenarios) and boundary positives; each `description` names the clause its expectation comes from. The [implementer guide](../../../../docs/governance/g1-implementer-guide.md) has the coverage matrix and the comparison rules. Added cases may declare four more optional expectations, which a consumer that does not know them may ignore at the cost of weaker checks:

- `codes`: the exact sorted list of blocking codes (`data.codes`);
- `tier`: the effective risk tier (`data.risk.tier`);
- `gates`: per gate, any of `mode`, `status` and `returns`;
- in `findings` and `notices`, `ref` and `path`, and a `code` ending in `*`, which names a code family (the specification names floor codes only as `POL-FLOOR-*`);
- `status`: the exit status, `valid` and per-stage `state` and `order` of `aip --json gate status request.json`;
- `event`: an event request file of the case, and the exit status, `legal` and findings of `aip --json gate event` on it.

Status and event envelopes are not part of strict mode.

[`scripts/g1-vectors/generate.mjs`](../../../../scripts/g1-vectors/generate.mjs) writes the added cases and their fixtures deterministically; it never touches the first 17. Cases of its *signed* world use a trusted policy whose approver keys are **published test-only keys**, derived at generation time from `SHA-256("aip-g1-vectors-test-only:" + name)` like `internal/g1/g1test`; anyone can sign with them, no private key is stored, and they must never appear in a real policy. [`scripts/g1-vectors/oracle.mjs`](../../../../scripts/g1-vectors/oracle.mjs) checks the canonical frames and the first 17 cases as before and gives every added case an independent verdict ([`oracle-verdict.mjs`](../../../../scripts/g1-vectors/oracle-verdict.mjs)) that must meet the declared expectations; it does not run the Go verifier or read `strict-results.json`.

| Coverage | Existing inputs |
|---|---|
| Schema selection and validation | unknown-version, invalid-schema |
| Canonical event, digest, statement and signature bytes | [canonical frames](canonical-frames.json), separate from CLI comparisons |
| Complete successes | agent-contribution, human-contribution, strict-quorum-early |
| Signature failure, conflict of interest | invalid-signature, contributor-self-approval (`SOD-APPROVER-IS-AUTHOR`) |
| Stale evidence and missing or failing checks | stale-approval, stale-required-check, missing-required-check, failed-required-check |
| Missing or foreign approval | missing-approval, different-change-approval |
| Weaker policy and invalid history | weakened-parent-policy, invalid-transition-history |
| Insufficient commit-order evidence | strict-quorum-late, strict-attested-order-unproven |
| Added: §10 scenarios 1–50 and boundaries | 118 cases; see the coverage matrix in the [implementer guide](../../../../docs/governance/g1-implementer-guide.md#6-coverage-matrix) |
