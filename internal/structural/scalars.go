package structural

import (
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

// YAML 1.2.2 core schema (P14): plain scalars are resolved here, never by the YAML library.
var (
	coreNull     = regexp.MustCompile(`^(?:null|Null|NULL|~|)$`)
	coreBool     = regexp.MustCompile(`^(?:true|True|TRUE|false|False|FALSE)$`)
	coreInt10    = regexp.MustCompile(`^[-+]?[0-9]+$`)
	coreIntOther = regexp.MustCompile(`^(?:0o[0-7]+|0x[0-9a-fA-F]+)$`)
	coreFloat    = regexp.MustCompile(`^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$`)
	coreInf      = regexp.MustCompile(`^[-+]?(?:\.inf|\.Inf|\.INF)$`)
	coreNaN      = regexp.MustCompile(`^(?:\.nan|\.NaN|\.NAN)$`)
	nonZeroDigit = regexp.MustCompile(`[1-9]`)
)

type plainKind int

const (
	kindStr plainKind = iota
	kindNull
	kindBool
	kindIntOther
	kindInt
	kindFloat
)

func classify(value string) plainKind {
	switch {
	case coreNull.MatchString(value):
		return kindNull
	case coreBool.MatchString(value):
		return kindBool
	case coreIntOther.MatchString(value):
		return kindIntOther
	case coreInt10.MatchString(value):
		return kindInt
	case coreFloat.MatchString(value), coreInf.MatchString(value), coreNaN.MatchString(value):
		return kindFloat
	}
	return kindStr
}

// checkScalar applies D3.3 (size in UTF-8 bytes, before any numeric conversion) and D3a (control
// characters in the decoded value). Go strings from the parser never hold surrogates (D3.6): the
// parser rejects surrogate escapes, which syntaxReject maps to D3-SURROGATE.
func checkScalar(value, pointer string) error {
	if len(value) > MaxScalar {
		return rejectf("D3-SCALAR", "%s", pointer)
	}
	for _, r := range value {
		if isControl(r) {
			return rejectf("D3-CONTROL", "%s, U+%04X", pointer, r)
		}
	}
	return nil
}

// resolve applies A4 and D3.5: quoted and block scalars are strings; plain scalars follow the core
// schema. Floats are allowed only inside an /extensions/<namespace>/... payload.
func resolve(value string, plain bool, pointer string) (any, error) {
	if !plain {
		return value, nil
	}
	switch classify(value) {
	case kindNull:
		return nil, nil
	case kindBool:
		return value == "true" || value == "True" || value == "TRUE", nil
	case kindIntOther:
		return nil, rejectf("D3-INT-FORM", "%s", pointer)
	case kindInt:
		n, ok := new(big.Int).SetString(value, 10)
		if !ok || n.CmpAbs(big.NewInt(MaxInt)) > 0 {
			return nil, rejectf("D3-INT-RANGE", "%s", pointer)
		}
		return n.Int64(), nil
	case kindFloat:
		if !(strings.HasPrefix(pointer, "/extensions/") && strings.Count(pointer, "/") >= 3) {
			return nil, rejectf("A4-FLOAT", "%s", pointer)
		}
		lowered := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(value), ".inf", "inf"), ".nan", "nan")
		number, _ := strconv.ParseFloat(lowered, 64) // overflow gives ±Inf and underflow ±0, as in Python
		mantissa := strings.SplitN(strings.ToLower(value), "e", 2)[0]
		if math.IsNaN(number) || math.IsInf(number, 0) || (number == 0 && nonZeroDigit.MatchString(mantissa)) {
			return nil, rejectf("D3-FLOAT-RANGE", "%s", pointer)
		}
		return number, nil
	}
	return value, nil
}
