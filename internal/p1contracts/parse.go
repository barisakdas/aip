// Package p1contracts is the Go side of the Proposed P1 revision-2 conformance check: the P1
// parser profile (protocol/governance/p1/parser-profile.md) and exact-token dispatch against the
// bundled candidate catalog. scripts/p1-contracts/p1_check.py is the Python mirror; both must
// produce byte-identical results for protocol/governance/p1/conformance/cases.json.
//
// This is documentary candidate tooling. A pass establishes no acceptance, authority, admission,
// evidence or lifecycle effect, and the package is not reachable from the aip command.
package p1contracts

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Parser-profile limits (revision 2).
const (
	FileLimit       = 65536
	ScalarLimit     = 4096
	DepthLimit      = 16
	TokenLimit      = 2048
	CollectionLimit = 64
	IntLimit        = 9007199254740991
)

// Parse outcome codes.
const (
	OK                 = "ok"
	CodeFileLimit      = "P1-PARSE-FILE-LIMIT"
	CodeEncoding       = "P1-PARSE-ENCODING"
	CodeDepth          = "P1-PARSE-DEPTH"
	CodeSyntax         = "P1-PARSE-SYNTAX"
	CodeRoot           = "P1-PARSE-ROOT"
	CodeDuplicateKey   = "P1-PARSE-DUPLICATE-KEY"
	CodeControl        = "P1-PARSE-CONTROL-CHARACTER"
	CodeScalarLimit    = "P1-PARSE-SCALAR-LIMIT"
	CodeTokenLimit     = "P1-PARSE-TOKEN-LIMIT"
	CodeCollectionSize = "P1-PARSE-COLLECTION-LIMIT"
	CodeNumber         = "P1-PARSE-NUMBER"
)

// priority orders the findings of a syntactically valid document; the first present one is reported.
var priority = []string{CodeEncoding, CodeRoot, CodeDuplicateKey, CodeControl, CodeScalarLimit,
	CodeTokenLimit, CodeCollectionSize, CodeNumber}

var errSyntax = errors.New("syntax")

// Parse applies the profile to exact stored bytes. It returns OK and the decoded root object, or one
// P1-PARSE-* code and nil. Stages: file size, raw encoding, lexical depth, syntax, then the
// highest-priority finding among the post-syntax checks.
func Parse(data []byte) (string, map[string]any) {
	if len(data) > FileLimit {
		return CodeFileLimit, nil
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) || !utf8.Valid(data) {
		return CodeEncoding, nil
	}
	if lexicalDepth(data) > DepthLimit {
		return CodeDepth, nil
	}
	flags, err := scan(data)
	if err != nil {
		return CodeSyntax, nil
	}
	if loneSurrogateEscape(data) {
		flags[CodeEncoding] = true
	}
	for _, code := range priority {
		if flags[code] {
			return code, nil
		}
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	root, ok := value.(map[string]any)
	if err != nil || !ok {
		return CodeSyntax, nil
	}
	return OK, root
}

// lexicalDepth is the deepest object/array nesting outside strings; it runs before any parser so
// recursion and allocation stay bounded on hostile input.
func lexicalDepth(data []byte) int {
	depth, deepest := 0, 0
	inString, escaped := false, false
	for _, b := range data {
		switch {
		case inString && escaped:
			escaped = false
		case inString && b == '\\':
			escaped = true
		case inString && b == '"':
			inString = false
		case inString:
		case b == '"':
			inString = true
		case b == '{' || b == '[':
			depth++
			if depth > deepest {
				deepest = depth
			}
		case b == '}' || b == ']':
			depth--
		}
	}
	return deepest
}

type frame struct {
	object    bool
	expectKey bool
	entries   int
	keys      map[string]bool
}

// scan is a full syntax pass collecting every post-syntax finding. A syntax error wins over all of
// them, including a lone surrogate escape (checked separately on the raw bytes).
func scan(data []byte) (map[string]bool, error) {
	flags := map[string]bool{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var stack []*frame
	tokens := 0
	first := true
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].expectKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if first || len(stack) != 0 {
				return nil, errSyntax
			}
			break
		}
		if err != nil {
			return nil, errSyntax
		}
		if !first && len(stack) == 0 {
			return nil, errSyntax // a second root value
		}
		if first {
			if d, ok := tok.(json.Delim); !ok || d != '{' {
				flags[CodeRoot] = true
			}
			first = false
		}
		tokens++
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				countElement(stack)
				stack = append(stack, &frame{object: t == '{', expectKey: t == '{', keys: map[string]bool{}})
			default:
				if stack[len(stack)-1].entries > CollectionLimit {
					flags[CodeCollectionSize] = true
				}
				stack = stack[:len(stack)-1]
				valueDone()
			}
		case string:
			checkString(t, flags)
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].expectKey {
				top := stack[n-1]
				if top.keys[t] {
					flags[CodeDuplicateKey] = true
				}
				top.keys[t] = true
				top.entries++
				top.expectKey = false
				continue
			}
			countElement(stack)
			valueDone()
		case json.Number:
			checkNumber(string(t), flags)
			countElement(stack)
			valueDone()
		default: // bool or nil
			countElement(stack)
			valueDone()
		}
	}
	if tokens > TokenLimit {
		flags[CodeTokenLimit] = true
	}
	return flags, nil
}

// countElement counts an array element; object members are counted by their key.
func countElement(stack []*frame) {
	if n := len(stack); n > 0 && !stack[n-1].object {
		stack[n-1].entries++
	}
}

func checkString(s string, flags map[string]bool) {
	for _, r := range s {
		if r <= 0x1F || (r >= 0x7F && r <= 0x9F) || r == 0x2028 || r == 0x2029 {
			flags[CodeControl] = true
			break
		}
	}
	if len(s) > ScalarLimit {
		flags[CodeScalarLimit] = true
	}
}

func checkNumber(s string, flags map[string]bool) {
	if len(s) > ScalarLimit {
		flags[CodeScalarLimit] = true
	}
	digits := strings.TrimPrefix(s, "-")
	if strings.ContainsAny(s, ".eE") || s == "-0" || len(digits) > 16 {
		flags[CodeNumber] = true
		return
	}
	if v, err := strconv.ParseUint(digits, 10, 64); err != nil || v > IntLimit {
		flags[CodeNumber] = true
	}
}

// loneSurrogateEscape reports a \uD800-\uDFFF escape that is not part of a high-low escape pair.
// Go's decoder would silently replace it with U+FFFD, so it is detected on the raw bytes.
func loneSurrogateEscape(data []byte) bool {
	inString := false
	for i := 0; i < len(data); i++ {
		b := data[i]
		if !inString {
			if b == '"' {
				inString = true
			}
			continue
		}
		if b == '"' {
			inString = false
			continue
		}
		if b != '\\' || i+1 >= len(data) {
			continue
		}
		if data[i+1] != 'u' {
			i++
			continue
		}
		code, ok := hex4(data, i+2)
		if !ok {
			return false // malformed escapes are syntax errors, reported earlier
		}
		i += 5
		switch {
		case code >= 0xD800 && code <= 0xDBFF:
			if i+6 < len(data) && data[i+1] == '\\' && data[i+2] == 'u' {
				if low, ok := hex4(data, i+3); ok && low >= 0xDC00 && low <= 0xDFFF {
					i += 6
					continue
				}
			}
			return true
		case code >= 0xDC00 && code <= 0xDFFF:
			return true
		}
	}
	return false
}

func hex4(data []byte, at int) (uint64, bool) {
	if at+4 > len(data) {
		return 0, false
	}
	v, err := strconv.ParseUint(string(data[at:at+4]), 16, 32)
	return v, err == nil
}
