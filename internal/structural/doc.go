// Package structural turns artifact bytes into a JSON-model instance and validates it against the
// accepted S6 schemas (B03-S1, AIP-004).
//
// Stages run in order and the first failure wins:
//  1. bytes and text: D3.3 size, D3.2 BOM and strict UTF-8, P6 lone CR, D3a control characters,
//     D3b line separators;
//  2. front matter (stories): P5;
//  3. YAML (patched go.yaml.in/yaml/v3), screened in event order: D3/D3.4 limits, aliases, anchors,
//     tags, directives, document markers, root, keys, duplicate keys, merge keys, scalar size and
//     content, then A4/D3.5 scalar resolution;
//  4. D3c: a raw TAB only inside quoted scalars or block-scalar content;
//  5. S6 schema dispatch and Draft 2020-12 validation against the embedded, offline catalog.
//
// The behaviour follows the B01-S7 reference harness (protocol/contracts/b01-slice-07). D1/D1a section
// binding is out of scope (K4).
//
// Results are structural classification only. They are never authorization, evidence, verification
// success, a lifecycle transition, closure or a security guarantee. Rejections carry a reason code and
// a location, never an input value (A10).
package structural
