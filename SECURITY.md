# Security policy

## Status

AIP is a draft. No version currently receives a security support commitment. The governed change gate (G1) is a Proposed candidate. [GitHub Free pilot scope](docs/governance/g1-free-pilot.md)

## Reporting a vulnerability

Report privately. Do not open a public issue for a suspected vulnerability.

Use **Security → Advisories → Report a vulnerability** when private vulnerability reporting is enabled. The maintainer verifies and records the private reporting channel before an announced preview.

Include what you can of the following:

- the commit you tested;
- the command or document that shows the problem;
- what an attacker gains (for example: a gate passes without a required approval).

Do not include secrets, private keys, or material you do not have the right to share.

There is no committed response time while the project is a draft. Reports are read by the project owner.

## What counts

Reports of most value are ways to make `aip gate check` pass when the documented rules say it must block, to make an approval count for something its signer did not approve, or to make the CI helper scripts produce a subject that does not describe the pull request.

Limits that the documentation already states are not vulnerabilities: see [the G1 specification](protocol/governance/g1/README.md) and [the enforcement guide](docs/governance/g1-enforcement.md).
