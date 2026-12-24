# Design: export orders as CSV (chg-0042)

Persona: architect. Sources: confluence-engineering-standards (Data formats standard, version 12,
mandatory for this persona) and jira-work-items (SHOP-118 revision 3).

## Decision

Add `ExportCSV(orders []Order) string` in a new file `src/orders/export.go` and a convenience
`ExportAll()` in `src/orders/service.go`. Standard library only (`strings`, `strconv`).

## Alternatives considered

- `encoding/csv`: rejected for now; ids and integers never need quoting. Revisit if free-text
  columns are added (recorded as decision d2).
- Streaming to an `io.Writer`: not needed at current volumes (under 10,000 orders per export).

## Conformance to standards

Data formats standard section 4: CSV with a header line, LF line endings, UTF-8, integers unformatted.
