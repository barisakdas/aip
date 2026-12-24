package refgraph

import "strings"

// The grammar checks below agree exactly with the embedded Accepted S6 catalog
// (internal/structural/catalog/schemas/common.schema.json); TestGrammarAgreesWithCatalog compares them.
// Through the CLI every instance has already passed that catalog, so these checks reject nothing
// there; they keep the core safe for any caller (defence in depth) and decide the finding code.

// storyID is D4.1: ^[A-Z][A-Z0-9]*-[0-9]{3,}$, at most 64 characters, no normalization.
func storyID(s string) bool {
	if len(s) == 0 || len(s) > 64 || s[0] < 'A' || s[0] > 'Z' {
		return false
	}
	dash := strings.IndexByte(s, '-')
	if dash < 0 {
		return false
	}
	for i := 1; i < dash; i++ {
		if !upper(s[i]) && !digit(s[i]) {
			return false
		}
	}
	tail := s[dash+1:]
	if len(tail) < 3 {
		return false
	}
	for i := 0; i < len(tail); i++ {
		if !digit(tail[i]) {
			return false
		}
	}
	return true
}

// checkID is FE F25: ^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$, at most 64 characters, no normalization.
func checkID(s string) bool {
	if len(s) == 0 || len(s) > 64 || s[0] < 'a' || s[0] > 'z' || s[len(s)-1] == '-' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == '-' {
			if s[i-1] == '-' {
				return false
			}
			continue
		}
		if !lower(c) && !digit(c) {
			return false
		}
	}
	return true
}

func upper(c byte) bool { return 'A' <= c && c <= 'Z' }
func lower(c byte) bool { return 'a' <= c && c <= 'z' }
func digit(c byte) bool { return '0' <= c && c <= '9' }

// isVCSName is D4.3: VCS metadata directories are always excluded (the schema compares them
// case-insensitively).
func isVCSName(s string) bool {
	return strings.EqualFold(s, ".git") || strings.EqualFold(s, ".hg") || strings.EqualFold(s, ".svn")
}

// isDeviceName is D4a: the segment's name before the first "." equals CON, PRN, AUX, NUL, COM1-COM9 or
// LPT1-LPT9, compared case-insensitively. COM0, LPT0, COM10 and names that only start with a device
// name are ordinary (D4a.3).
func isDeviceName(seg string) bool {
	base := strings.ToUpper(seg)
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	switch base {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	return len(base) == 4 && (base[:3] == "COM" || base[:3] == "LPT") && '1' <= base[3] && base[3] <= '9'
}

// maxPath and maxSegment are the D4.2 bounds.
const (
	maxPath    = 240
	maxSegment = 64
)

// pathCode returns "" for a D4.2 portable local path and otherwise the most specific finding code.
// The order of the checks fixes which code a path with several faults gets: absolute (D4.2 "absolute,
// drive and UNC paths"), backslash, length, then per segment in order: empty, traversal ("." and ".."),
// characters (percent encoding, ":" streams and any other byte), length, trailing dot, VCS name (D4.3),
// device basename (D4a).
func pathCode(p string) string {
	switch {
	case p == "":
		return CodePathInvalid
	case p[0] == '/' || p[0] == '\\' || len(p) >= 2 && p[1] == ':' && (upper(p[0]) || lower(p[0])):
		return CodePathAbsolute
	case strings.IndexByte(p, '\\') >= 0:
		return CodePathBackslash
	case len(p) > maxPath:
		return CodePathInvalid
	}
	for _, seg := range strings.Split(p, "/") {
		switch {
		case seg == "":
			return CodePathInvalid
		case seg == "." || seg == "..":
			return CodePathTraversal
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !upper(c) && !lower(c) && !digit(c) && c != '.' && c != '_' && c != '-' {
				return CodePathInvalid
			}
		}
		switch {
		case len(seg) > maxSegment, seg[len(seg)-1] == '.':
			return CodePathInvalid
		case isVCSName(seg):
			return CodePathVCS
		case isDeviceName(seg):
			return CodePathDeviceName
		}
	}
	return ""
}

// standardsPrefix is FB F05/F09: canonicalPolicy and riskPolicy paths lie under .ai/standards/ (exact
// case; ADR-004 keeps .ai/standards/ the canonical standards location).
const standardsPrefix = ".ai/standards/"

// maxURL is the D6.1 bound.
const maxURL = 2048

// issueURL is D6.1 as the S6 schema encodes it: "https://", one or more dot-separated host labels of
// ASCII letters, digits and interior hyphens (IDN only as punycode), then optionally "/" and a path of
// printable ASCII without space, "#" or "?". So userinfo, a port, a query and a fragment are all
// refused, and nothing is normalized.
func issueURL(u string) bool {
	const scheme = "https://"
	if len(u) > maxURL || !strings.HasPrefix(u, scheme) {
		return false
	}
	rest := u[len(scheme):]
	host, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		host, path = rest[:i], rest[i:]
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; !upper(c) && !lower(c) && !digit(c) && c != '-' {
				return false
			}
		}
	}
	for i := 1; i < len(path); i++ {
		c := path[i]
		if c < 0x21 || c > 0x7e || c == '#' || c == '?' {
			return false
		}
	}
	return true
}
