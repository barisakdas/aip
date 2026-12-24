package p1contracts

import (
	"encoding/json"
	"fmt"
	"io/fs"

	"github.com/barisakdas/aip/internal/structural"
)

// CatalogPath is the candidate catalog inside the protocol tree; its resource paths are relative
// to protocol/.
const CatalogPath = "governance/p1/conformance/catalog.json"

// Checker validates P1 candidate documents: Parse, then exact-token dispatch and Draft 2020-12
// schema validation with annotation-only "format" (the P1 schemas carry no format keyword).
type Checker struct {
	catalog *structural.Catalog
}

// catalogFS serves the candidate catalog file as catalog.json, the name the structural loader
// reads, and every other path from the protocol tree unchanged.
type catalogFS struct{ protocol fs.FS }

func (c catalogFS) Open(name string) (fs.File, error) {
	if name == "catalog.json" {
		return c.protocol.Open(CatalogPath)
	}
	return c.protocol.Open(name)
}

// NewChecker compiles the candidate catalog from a trusted, bundled protocol tree.
func NewChecker(protocol fs.FS) (*Checker, error) {
	raw, err := fs.ReadFile(protocol, CatalogPath)
	if err != nil {
		return nil, err
	}
	var head struct {
		URIPrefix string `json:"uriPrefix"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, err
	}
	if head.URIPrefix != "urn:aip:candidate:p1:" {
		return nil, fmt.Errorf("candidate catalog: unexpected uriPrefix %q", head.URIPrefix)
	}
	cat, err := structural.LoadCandidateCatalog(catalogFS{protocol})
	if err != nil {
		return nil, err
	}
	return &Checker{catalog: cat}, nil
}

// Check returns the parse outcome and the schema outcome ("valid", "invalid", "unsupported",
// "family-mismatch", or "not-evaluated" after a parse rejection) for a document expected to
// belong to family.
func (c *Checker) Check(data []byte, family string) (parse, schema string, err error) {
	code, root := Parse(data)
	if code != OK {
		return code, "not-evaluated", nil
	}
	out, err := c.catalog.Validate(root, family)
	if err != nil {
		return code, "", err
	}
	if out.Result == "ok" {
		return code, "valid", nil
	}
	return code, out.Result, nil
}
