# Scope and impact: export orders as CSV (chg-0042)

Stage: analysis. Persona: tech-lead. Source: jira-work-items, SHOP-118 revision 3.

## Problem

Finance downloads orders by hand from the admin screen. They need one CSV file per export.

## Scope

- In: a CSV export of the order list (`id`, `total`), callable from the service layer.
- Out: scheduling, e-mail delivery, any change to authentication or payments.

## Impact

Only `src/orders/` changes. No schema, migration, authentication or payment code is touched,
so the expected risk tier is the policy default (`medium`).

## Acceptance criteria

1. The export has a header line `id,total`.
2. Totals are written in minor currency units, as stored.
3. An empty order list gives a file with only the header line.
