package resumecheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

const MaxInputBytes = 1048576
const MaxDepth = 64

// Decode accepts one bounded UTF-8 JSON object, rejecting duplicate keys before
// they can be silently overwritten by encoding/json. These transport limits are
// experimental command limits, not changes to the artifact contracts.
func Decode(r io.Reader) (map[string]any, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxInputBytes || !utf8.Valid(b) || !validEscapes(b) {
		return nil, errors.New("invalid input size or encoding")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, err := decodeValue(d, 0)
	if err != nil {
		return nil, err
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, errors.New("trailing input")
	}
	m := object(v)
	if m == nil {
		return nil, errors.New("expected object")
	}
	return m, nil
}

// encoding/json replaces unpaired UTF-16 escapes with U+FFFD; reject instead.
func validEscapes(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			continue
		}
		i++
		if i >= len(b) {
			return false
		}
		if b[i] != 'u' {
			continue
		}
		if i+4 >= len(b) {
			return false
		}
		n, err := strconv.ParseUint(string(b[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if n >= 0xdc00 && n <= 0xdfff {
			return false
		}
		if n < 0xd800 || n > 0xdbff {
			continue
		}
		if i+6 >= len(b) || b[i+1] != '\\' || b[i+2] != 'u' {
			return false
		}
		low, err := strconv.ParseUint(string(b[i+3:i+7]), 16, 16)
		if err != nil || low < 0xdc00 || low > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}

func decodeValue(d *json.Decoder, depth int) (any, error) {
	if depth > MaxDepth {
		return nil, errors.New("input depth exceeded")
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('{'):
		m := map[string]any{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, err
			}
			k, ok := key.(string)
			if !ok {
				return nil, errors.New("invalid key")
			}
			if _, exists := m[k]; exists {
				return nil, errors.New("duplicate key")
			}
			v, err := decodeValue(d, depth+1)
			if err != nil {
				return nil, err
			}
			m[k] = v
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return nil, errors.New("invalid object")
		}
		return m, nil
	case json.Delim('['):
		a := []any{}
		for d.More() {
			v, err := decodeValue(d, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return nil, errors.New("invalid array")
		}
		return a, nil
	default:
		if _, ok := t.(json.Delim); ok {
			return nil, errors.New("unexpected delimiter")
		}
		if n, ok := t.(json.Number); ok {
			// Bound later schema-engine big-number work, including tiny exponents.
			s := string(n)
			if len(s) > 64 {
				return nil, errors.New("number limit exceeded")
			}
			if i := strings.IndexAny(s, "eE"); i >= 0 {
				e, err := strconv.Atoi(s[i+1:])
				if err != nil || e < -308 || e > 308 {
					return nil, errors.New("exponent limit exceeded")
				}
			}
		}
		return t, nil
	}
}

// Exit statuses of Check under the ic02-cli-2 contract (IC-02 revision 2, D07-R2).
const (
	ExitConsistent = 0 // no codes: the supplied snapshot is consistent, never authorized
	ExitError      = 1 // RES-CHECK-ERROR: the checker itself failed
	ExitRejected   = 4 // one or more codes, RES-INPUT-INVALID included
)

// CodeInputUnreadable is the code a caller reports when the snapshot file cannot be opened.
// Check never returns it: it only ever receives an already opened reader.
const CodeInputUnreadable = "RES-INPUT-UNREADABLE"

// loadChecker is replaced only by tests, to exercise the RES-CHECK-ERROR path.
var loadChecker = newChecker

// Check is the complete input-to-result pipeline: bounded decoding, the context
// check, the embedded schemas, then the resume rules. It returns the sorted codes
// and the exit status. An empty list means consistency of the supplied snapshot,
// never authority to resume.
func Check(r io.Reader) (codes []string, exit int) {
	input, err := Decode(r)
	if err != nil {
		return []string{"RES-INPUT-INVALID"}, ExitRejected
	}
	checker, err := loadChecker()
	if err != nil {
		return []string{"RES-CHECK-ERROR"}, ExitError
	}
	codes, err = checker.check(input)
	if err != nil {
		return []string{"RES-CHECK-ERROR"}, ExitError
	}
	if len(codes) > 0 {
		return codes, ExitRejected
	}
	return []string{}, ExitConsistent
}
