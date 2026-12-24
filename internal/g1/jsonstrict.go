package g1

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// JSON decoding codes (G1 §2: a strict bounded parser, duplicate keys rejected).
const (
	CodeJSONSyntax    = "IN-JSON-SYNTAX"
	CodeJSONDuplicate = "IN-JSON-DUPLICATE-KEY"
	CodeJSONDepth     = "IN-JSON-DEPTH"
	CodeJSONUTF8      = "IN-JSON-UTF8"
	CodeJSONNumber    = "IN-JSON-NUMBER"
	CodeJSONTrailing  = "IN-JSON-TRAILING"
)

// maxDepth is the D3 collection depth; maxSafeInt the D3.5 integer bound.
const (
	maxDepth   = 16
	maxSafeInt = 1<<53 - 1
)

var integerLiteral = regexp.MustCompile(`^-?(?:0|[1-9][0-9]{0,15})$`)

type jsonError struct{ code string }

func (e *jsonError) Error() string { return e.code }

// decodeStrict decodes one JSON value into the JSON model (map[string]any, []any, string, int64, bool,
// nil). It rejects invalid UTF-8, duplicate keys (after unescaping), nesting deeper than 16 containers,
// trailing data and every number that is not an integer literal within ±(2^53-1): no G1 schema has a
// non-integer number. It returns the reason code, or "".
func decodeStrict(data []byte) (any, string) {
	if !utf8.Valid(data) {
		return nil, CodeJSONUTF8
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		var je *jsonError
		if errors.As(err, &je) {
			return nil, je.code
		}
		return nil, CodeJSONSyntax
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, CodeJSONTrailing
	}
	return v, ""
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		if t != '{' && t != '[' {
			return nil, &jsonError{CodeJSONSyntax}
		}
		if depth+1 > maxDepth {
			return nil, &jsonError{CodeJSONDepth}
		}
		if t == '[' {
			list := []any{}
			for dec.More() {
				v, err := decodeValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return list, nil
		}
		obj := map[string]any{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := kt.(string)
			if !ok {
				return nil, &jsonError{CodeJSONSyntax}
			}
			if _, dup := obj[key]; dup {
				return nil, &jsonError{CodeJSONDuplicate}
			}
			v, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = v
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return obj, nil
	case json.Number:
		s := string(t)
		if !integerLiteral.MatchString(s) {
			return nil, &jsonError{CodeJSONNumber}
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n > maxSafeInt || n < -maxSafeInt {
			return nil, &jsonError{CodeJSONNumber}
		}
		return n, nil
	case string, bool, nil:
		return t, nil
	}
	return nil, &jsonError{CodeJSONSyntax}
}
