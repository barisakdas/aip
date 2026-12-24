// Package g1 holds the G1 governed change gate slice: the embedded Proposed candidate schemas and
// their offline validation. Candidate tokens never enter the Accepted Core catalog.
package g1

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

// The catalog directory is a byte-identical copy of protocol/governance/g1/catalog.json and
// protocol/governance/g1/schemas; a test compares the two (go:embed cannot reach protocol/).
//
//go:embed catalog/catalog.json catalog/schemas/*.json
var catalogFS embed.FS

const (
	draft2020 = "https://json-schema.org/draft/2020-12/schema"
	// CandidatePrefix is the URN namespace of the G1 candidate schemas. It is disjoint from the
	// Accepted Core namespace urn:aip:schema: and from the P1 namespace.
	CandidatePrefix = "urn:aip:candidate:g1:"
	// regexTimeout bounds one ECMA-262 pattern match.
	regexTimeout = 250 * time.Millisecond
)

// ErrRegexTimeout means a pattern match ran out of time; the instance is left unclassified.
var ErrRegexTimeout = errors.New("g1 schema validation: regular-expression time limit exceeded")

// Diagnostic is one failing leaf of a schema validation. InstancePath is a JSON Pointer into the
// instance, SchemaPath the absolute schema location, Keyword the failing keyword.
type Diagnostic struct {
	InstancePath, SchemaPath, Keyword string
}

type catalog struct {
	mu       sync.Mutex
	timeouts atomic.Int64
	schemas  map[string]*jsonschema.Schema // schemaVersion token -> schema
	tokens   []string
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
	return nil, fmt.Errorf("g1 catalog: offline, refusing to load %q", url)
}

var (
	once    sync.Once
	loaded  *catalog
	loadErr error
)

func embedded() (*catalog, error) {
	once.Do(func() {
		sub, err := fs.Sub(catalogFS, "catalog")
		if err != nil {
			loadErr = err
			return
		}
		loaded, loadErr = loadCatalog(sub, regexTimeout)
	})
	return loaded, loadErr
}

// Tokens returns the schemaVersion tokens of the candidate catalog, sorted.
func Tokens() []string {
	c, err := embedded()
	if err != nil {
		return nil
	}
	return append([]string(nil), c.tokens...)
}

// Validate checks one decoded JSON-model value (map[string]any, []any, string, float64, bool, nil)
// against the schema for the exact schemaVersion token. The error is non-nil for an unknown token,
// a catalog failure or a regular-expression timeout; diagnostics are sorted.
func Validate(token string, instance any) ([]Diagnostic, error) {
	c, err := embedded()
	if err != nil {
		return nil, err
	}
	return c.validate(token, instance)
}

func (c *catalog) validate(token string, instance any) ([]Diagnostic, error) {
	schema, ok := c.schemas[token]
	if !ok {
		return nil, fmt.Errorf("g1: unknown schemaVersion token %q", token)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	before := c.timeouts.Load()
	err := schema.Validate(instance)
	if c.timeouts.Load() != before {
		return nil, ErrRegexTimeout
	}
	if err == nil {
		return []Diagnostic{}, nil
	}
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return nil, err
	}
	return diagnostics(ve), nil
}

func diagnostics(ve *jsonschema.ValidationError) []Diagnostic {
	seen := map[Diagnostic]bool{}
	var walk func(e *jsonschema.ValidationError)
	walk = func(e *jsonschema.ValidationError) {
		if len(e.Causes) == 0 {
			kw := ""
			if path := e.ErrorKind.KeywordPath(); len(path) > 0 {
				kw = path[len(path)-1]
			}
			ptr := ""
			for _, seg := range e.InstanceLocation {
				ptr += "/" + strings.ReplaceAll(strings.ReplaceAll(seg, "~", "~0"), "/", "~1")
			}
			seen[Diagnostic{InstancePath: ptr, SchemaPath: e.SchemaURL, Keyword: kw}] = true
			return
		}
		for _, c := range e.Causes {
			walk(c)
		}
	}
	walk(ve)
	out := make([]Diagnostic, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.InstancePath != b.InstancePath {
			return a.InstancePath < b.InstancePath
		}
		if a.SchemaPath != b.SchemaPath {
			return a.SchemaPath < b.SchemaPath
		}
		return a.Keyword < b.Keyword
	})
	return out
}

// checkRefs is the meta-check run before compiling: the resource declares Draft 2020-12 and its own
// catalog URN, and every reference is a fragment or names a catalog resource. Relative, remote, file
// and unknown references fail the whole catalog.
func checkRefs(uri string, doc any, resources map[string]string) error {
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
					case strings.HasPrefix(ref, CandidatePrefix):
						base, _, _ := strings.Cut(ref, "#")
						if _, known := resources[base]; !known {
							return fmt.Errorf("%s%s/%s: unknown resource", uri, pointer, k)
						}
					default:
						return fmt.Errorf("%s%s/%s: non-local reference", uri, pointer, k)
					}
				}
				if err := walk(c, pointer+"/"+k); err != nil {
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

func loadCatalog(fsys fs.FS, timeout time.Duration) (*catalog, error) {
	raw, err := fs.ReadFile(fsys, "catalog.json")
	if err != nil {
		return nil, err
	}
	var file struct {
		URIPrefix string `json:"uriPrefix"`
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
	if file.URIPrefix != CandidatePrefix {
		return nil, fmt.Errorf("g1 catalog: unexpected uriPrefix %q", file.URIPrefix)
	}
	c := &catalog{schemas: map[string]*jsonschema.Schema{}}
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
		if !strings.HasPrefix(uri, CandidatePrefix) || !fs.ValidPath(rel) {
			return nil, fmt.Errorf("g1 catalog resource %q: invalid URN or path", uri)
		}
		data, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return nil, err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", uri, err)
		}
		if err := checkRefs(uri, doc, file.Resources); err != nil {
			return nil, err
		}
		if err := compiler.AddResource(uri, doc); err != nil {
			return nil, err
		}
	}
	for _, a := range file.Artifacts {
		if _, dup := c.schemas[a.SchemaVersion]; dup {
			return nil, fmt.Errorf("g1 catalog: duplicate schemaVersion %q", a.SchemaVersion)
		}
		if !strings.HasPrefix(a.Schema, CandidatePrefix) {
			return nil, fmt.Errorf("g1 catalog: %q is outside the candidate namespace", a.Schema)
		}
		s, err := compiler.Compile(a.Schema)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", a.Schema, err)
		}
		c.schemas[a.SchemaVersion] = s
		c.tokens = append(c.tokens, a.SchemaVersion)
	}
	sort.Strings(c.tokens)
	return c, nil
}
