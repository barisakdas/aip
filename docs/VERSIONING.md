# Versioning

Status: draft policy. It describes how this repository will number what it publishes; it does not create a release. The version and prerelease plan is still an open item under IC-13 ([rights owner statement](../scripts/release/snapshot-scope.md#scope-10), "Still open under IC-13"); this page records the current intent and changes when that item is decided.

## The project is pre-1.0

Nothing in this repository is a stable release, and no compatibility or support promise is made. `aip version` prints `aip dev-scaffold` (JSON `"version":"dev-scaffold"`, coverage `scaffold-only`): a build from source, not a released version.

## Three things are versioned separately

| What | Where the version lives | How it changes |
|---|---|---|
| **Protocol documents**: the RFC ([docs/rfcs/AIP_RFC_v1.0.md](../scripts/release/snapshot-scope.md#scope-23), a draft despite its file name) and the G1 specification ([protocol/governance/g1/README.md](../protocol/governance/g1/README.md), a Proposed candidate) | The document's own status line and its decision records (`docs/adrs/`, `.ai/decisions/`) | By decision records; an Accepted decision is changed only by a new decision |
| **Document schema tokens**: the `schemaVersion` of every G1 document (`g1-policy-1`, `g1-change-1`, `g1-request-1`, `g1-subject-1`, `g1-checks-1`, `g1-attestations-1`, `g1-approval-1`, `g1-event-request-1`, `g1-sign-request-1`) | The `schemaVersion` field of each document, checked exactly by the loader | A change that makes an existing valid document invalid, or changes its meaning, needs a new token (`-2`); while G1 is a candidate, a token may still change without one, and such a change is listed in the changelog |
| **CLI contract token**: `ic02-cli-4` (Proposed candidate revision of IC-02) | `aip --json version` and every JSON envelope (`"cliContract"`) | A change to the command grammar, exit codes or the JSON envelope bumps the revision (`ic02-cli-5`) under an IC-02 decision record; new commands and text-only output (hints, notices) are added within a candidate revision and listed in the changelog |

A repository tag will name a snapshot of all three together; it does not replace any of them. A tool that reads AIP documents or output should check the schema token and the contract token, not the tag.

## What a `v0.x.y` tag will mean

The proposed first preview profile evaluates governed changes at protected merge. These three tracks have separate scopes:

| Track | Role in the preview |
|---|---|
| Core | Accepted design rules where recorded in ADRs. The preview does not claim Core lifecycle conformance. |
| G1 | Proposed merge verifier and public vectors. The change record lives under `.ai/changes/`. The GitHub Free App pilot exercised live protected merges with synthetic fixtures. Deployment qualification still includes human authority and policy transitions. [Pilot results](governance/g1-free-pilot.md) |
| P1 | Proposed governance and authority contracts. G1 does not implement P1 tenant, context or execution controls. |

The verifier-only build disables experimental change writes. The preview covers commit ordering where supported, not authorization before local work starts. Existing repository migration and additional hosting providers require separate qualification.

When tags start, a `v0.x.y` tag is a **draft snapshot**:

- no compatibility promise between any two `0.x` tags; candidate contracts (G1, `ic02-cli-4`, the `g1-*-1` schemas) may change, and the changelog says how;
- no security support commitment (see [SECURITY.md](../SECURITY.md));
- the release notes state the draft status and what is not supported, as ADR-024 requires;
- `x` increases for changes that may break users, `y` for fixes and documentation.

No tag exists yet.

## Before `v1.0.0`

[ADR-024](adrs/AIP-ADR-024.md) states that stable v1.0 must not be claimed until published acceptance tests, a support matrix, a threat model, compatibility checks, migration rules and maintainer approval are satisfied. For this repository that means at least:

- the contracts a stable release relies on are Accepted, not candidates (the G1 specification, its schemas and the CLI contract revision);
- the gate and its CI templates have run on at least one real hosting service, with the results recorded;
- a published conformance suite that another implementation can run;
- a support matrix (platforms, Go version, hosting services) and a migration statement for existing repositories;
- the items still open under IC-13: repository governance and maintainers, release signing and channels, the version and prerelease plan, supported platforms, the migration and support promise.

Until then the README's project status table is the authoritative statement of what each part is.

See also: [CHANGELOG.md](../CHANGELOG.md).
