# Security review (chg-0042)

Persona: security. Source: confluence-engineering-standards.

- The export contains order ids and totals only; no personal data.
- Spreadsheet formula injection: not possible, every value is an id or an integer.
- No change to authentication, authorization or payments.

Outcome: no security finding.
