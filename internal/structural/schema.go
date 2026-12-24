package structural

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dlclark/regexp2"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The catalog directory is a byte-identical copy of the accepted S6 catalog and schemas
// (protocol/contracts/b01-slice-06); a test compares the two.
//
//go:embed catalog/catalog.json catalog/schemas/*.json
var catalogFS embed.FS

// RegexTimeout bounds one ECMA-262 pattern match during validation.
const RegexTimeout = 250 * time.Millisecond

const (
	draft2020    = "https://json-schema.org/draft/2020-12/schema"
	schemaPrefix = "urn:aip:schema:"
	// candidatePrefix names the Proposed P1 candidate catalog. It is disjoint from schemaPrefix,
	// so a candidate resource can never be compiled into, or referenced from, the Core catalog.
	candidatePrefix = "urn:aip:candidate:p1:"
)

// ErrRegexTimeout means a pattern match ran out of time; the instance is left unclassified (fail closed).
var ErrRegexTimeout = errors.New("schema validation: regular-expression time limit exceeded")

// Outcome is the stage-6 result: "ok", "invalid", "unsupported" or "family-mismatch", plus the
// failing keywords for "invalid".
type Outcome struct {
	Result   string
	Keywords []string
}

// Catalog holds the compiled S6 schemas. Validation is serialised so a regex timeout is attributed to
// the call that hit it.
type Catalog struct {
	mu       sync.Mutex
	timeouts atomic.Int64
	schemas  map[string]*jsonschema.Schema // artifact family -> schema
	families map[string]string             // schemaVersion token -> artifact family
}

type ecmaRegexp struct {
	re       *regexp2.Regexp
	timeouts *atomic.Int64
}

// MatchString treats a timeout as a non-match and counts it; Validate then fails the whole call.
func (e ecmaRegexp) MatchString(s string) bool {
	ok, err := e.re.MatchString(s)
	if err != nil {
		e.timeouts.Add(1)
		return false
	}
	return ok
}

func (e ecmaRegexp) String() string { return e.re.String() }

type refuseLoader struct{}

func (refuseLoader) Load(url string) (any, error) {
	return nil, fmt.Errorf("offline catalog: refusing to load %q", url)
}

// LoadCatalog compiles the embedded S6 catalog offline.
func LoadCatalog() (*Catalog, error) {
	sub, err := fs.Sub(catalogFS, "catalog")
	if err != nil {
		return nil, err
	}
	return loadCatalog(sub, RegexTimeout)
}

// LoadOfflineCatalog compiles an explicitly supplied, bundled catalog with the
// same offline reference policy and bounded ECMA-262 engine as the S6 catalog.
// Callers must supply trusted application resources, never project-selected schemas.
func LoadOfflineCatalog(fsys fs.FS) (*Catalog, error) {
	return loadCatalog(fsys, RegexTimeout)
}

// LoadCandidateCatalog compiles a bundled Proposed P1 candidate catalog with the same offline
// reference policy, bounded ECMA-262 engine and annotation-only "format" as the Core catalog.
// Every resource URN must start with urn:aip:candidate:p1:; Core URNs are refused. It grants no
// acceptance: candidate tokens never enter the Accepted Core catalog through this path.
func LoadCandidateCatalog(fsys fs.FS) (*Catalog, error) {
	return loadCatalogWithPrefix(fsys, RegexTimeout, candidatePrefix)
}

// checkRefs is the S6 meta-check, run before compiling: the resource declares Draft 2020-12 and its
// own catalog URN, and every reference is a fragment ("#...") or names a catalog resource. Relative,
// remote, file and unknown references fail the whole catalog.
func checkRefs(uri string, doc any, resources map[string]string, prefix string) error {
	root, ok := doc.(map[string]any)
	if !ok || root["$schema"] != draft2020 || root["$id"] != uri {
		return fmt.Errorf("%s: $schema/$id mismatch", uri)
	}
	var walk func(v any, pointer string) error
	walk = func(v any, pointer string) error {
		switch t := v.(type) {
		case map[string]any:
			for k, c := range t {
				if k == "$ref" || k == "$dynamicRef" || k == "$recursiveRef" {
					ref, ok := c.(string)
					if !ok {
						return fmt.Errorf("%s%s/%s: reference is not a string", uri, pointer, k)
					}
					switch {
					case strings.HasPrefix(ref, "#"):
					case strings.HasPrefix(ref, prefix):
						base, _, _ := strings.Cut(ref, "#")
						if _, known := resources[base]; !known {
							return fmt.Errorf("%s%s/%s: unknown resource", uri, pointer, k)
						}
					default:
						return fmt.Errorf("%s%s/%s: non-local reference", uri, pointer, k)
					}
				}
				if err := walk(c, pointer+"/"+escapePointer(k)); err != nil {
					return err
				}
			}
		case []any:
			for i, c := range t {
				if err := walk(c, fmt.Sprintf("%s/%d", pointer, i)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(doc, "")
}

func loadCatalog(fsys fs.FS, timeout time.Duration) (*Catalog, error) {
	return loadCatalogWithPrefix(fsys, timeout, schemaPrefix)
}

func loadCatalogWithPrefix(fsys fs.FS, timeout time.Duration, prefix string) (*Catalog, error) {
	raw, err := fs.ReadFile(fsys, "catalog.json")
	if err != nil {
		return nil, err
	}
	var file struct {
		Artifacts []struct {
			Artifact      string `json:"artifact"`
			SchemaVersion string `json:"schemaVersion"`
			Schema        string `json:"schema"`
		} `json:"artifacts"`
		Resources map[string]string `json:"resources"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, err
	}
	c := &Catalog{schemas: map[string]*jsonschema.Schema{}, families: map[string]string{}}
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.UseLoader(refuseLoader{})
	compiler.UseRegexpEngine(func(pattern string) (jsonschema.Regexp, error) {
		re, err := regexp2.Compile(pattern, regexp2.ECMAScript)
		if err != nil {
			return nil, err
		}
		re.MatchTimeout = timeout
		return ecmaRegexp{re: re, timeouts: &c.timeouts}, nil
	})
	uris := make([]string, 0, len(file.Resources))
	for uri := range file.Resources {
		uris = append(uris, uri)
	}
	sort.Strings(uris)
	for _, uri := range uris {
		rel := file.Resources[uri]
		if !strings.HasPrefix(uri, prefix) || !fs.ValidPath(rel) {
			return nil, fmt.Errorf("catalog resource %q: invalid URN or path", uri)
		}
		data, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return nil, err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", uri, err)
		}
		if err := checkRefs(uri, doc, file.Resources, prefix); err != nil {
			return nil, err
		}
		if err := compiler.AddResource(uri, doc); err != nil {
			return nil, err
		}
	}
	for _, a := range file.Artifacts {
		if _, dup := c.families[a.SchemaVersion]; dup {
			return nil, fmt.Errorf("duplicate schemaVersion %q", a.SchemaVersion)
		}
		s, err := compiler.Compile(a.Schema)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", a.Schema, err)
		}
		c.schemas[a.Artifact] = s
		c.families[a.SchemaVersion] = a.Artifact
	}
	return c, nil
}

// Validate dispatches by the exact schemaVersion token and validates against the family's schema.
func (c *Catalog) Validate(instance map[string]any, family string) (Outcome, error) {
	token, ok := instance["schemaVersion"].(string)
	dispatched, known := c.families[token]
	if !ok || !known {
		return Outcome{Result: "unsupported"}, nil
	}
	if dispatched != family {
		return Outcome{Result: "family-mismatch"}, nil
	}
	return c.validateFamily(instance, family)
}

// validateFamily validates any JSON-model value against a family's schema, without dispatch.
func (c *Catalog) validateFamily(instance any, family string) (Outcome, error) {
	schema, ok := c.schemas[family]
	if !ok {
		return Outcome{}, fmt.Errorf("unknown artifact family %q", family)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	before := c.timeouts.Load()
	err := schema.Validate(instance)
	if c.timeouts.Load() != before {
		return Outcome{}, ErrRegexTimeout
	}
	if err == nil {
		return Outcome{Result: "ok"}, nil
	}
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return Outcome{}, err
	}
	return Outcome{Result: "invalid", Keywords: keywords(ve)}, nil
}

// keywords lists the failing keywords, sorted. "$ref" is dropped: it only wraps the referenced
// schema's own failures (the reference harness reports leaf keywords).
func keywords(ve *jsonschema.ValidationError) []string {
	seen := map[string]bool{}
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		for _, k := range e.ErrorKind.KeywordPath() {
			if k != "$ref" {
				seen[k] = true
			}
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
