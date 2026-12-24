# Development notes (chg-0042)

Persona: developer. Source: confluence-engineering-standards (Data formats standard, version 12).

## Changes

- `src/orders/export.go` (new): `ExportCSV`.
- `src/orders/service.go`: `ExportAll` calls `ExportCSV(List())`.

## Tests

Unit tests cover the header line, an empty list and two orders. CI runs `unit-tests`, `lint`,
`sast` and `dependency-scan`; their results are supplied to the gate by CI, never written here.
