// Package refgraph is the AIP-005 reference and dependency-graph analysis: the semantic checks that
// ADR-015.5 requires beside schema validation and that D4.1, FC ("Not verified") and FE ("Not verified")
// leave to B04. It is a Proposed candidate (IC-02 revision 5, ic02-cli-5); nothing here is Accepted.
//
// The core is pure. Analyze takes the structurally valid artifacts of one project (JSON-model instances
// already accepted by the S6 catalog) and a Resolver, the only port: it answers, for one portable
// project-relative path, what the file system holds there. Analyze never opens, reads or executes a
// file, never fetches anything, and gives the same Report for the same input in any order.
//
// What it checks, and the rule each check comes from:
//   - ID grammar and duplicate IDs: D4.1 (story IDs, "global uniqueness ... B04"), FE F25 (check IDs,
//     "project-wide uniqueness is a semantic (B04) check");
//   - story dependencies: FC F15 (items are story IDs), ADR-015.5 (references and dependency cycles);
//     dangling, self and cycle findings name the offending edges;
//   - local references: D4.2 (portable path grammar), D4a (device basenames), D4.3 (project root, VCS
//     metadata excluded), D4.4 (no link anywhere on the path), D4.5 (exact case, case-fold collisions
//     fail closed), D4.6 (regular files only); FB F05/F09 (paths under .ai/standards/), FB F06
//     (requiredChecks point at required-check documents);
//   - issue references: D6.1 shape, D6.2 always unresolved ("unresolved-issue"), D6.3 no gate effect;
//     FC F18 (an issue-only story can never satisfy a specification-binding gate).
//
// What it never claims: a Report is not a lifecycle transition, dependency satisfaction, closure,
// authority, policy trust, evidence or a security guarantee (FC owner condition 2, FD condition 2,
// FE governing rule, FB condition 2, ADR-013.4). Targets of specifications, bindings and policy
// references are general documents that are never parsed or followed (FD condition 1). Where no
// Accepted record defines the behaviour, Analyze reports REF-UNDEFINED-BY-CONTRACT with a reason
// instead of choosing one.
package refgraph
