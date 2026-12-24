package govern

import "strings"

// validPath reports a repository-relative POSIX path: no empty, "." or ".." segment, no leading "/",
// no backslash (§2).
func validPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if s == "" || s == "." || s == ".." {
			return false
		}
	}
	return true
}

// validPattern reports a §2 path pattern. It is a valid path with an optional trailing "/"; "**" is
// legal only as a whole segment (an embedded "**" is refused rather than read as two "*").
func validPattern(p string) bool {
	body := strings.TrimSuffix(p, "/")
	if !validPath(body) {
		return false
	}
	for _, s := range strings.Split(body, "/") {
		if s != "**" && strings.Contains(s, "**") {
			return false
		}
	}
	return true
}

// MatchPath reports whether path matches pattern (§2): segments separated by "/"; "*" matches within one
// segment; "**" as a whole segment matches zero or more segments; a pattern ending in "/" matches every
// path strictly below that directory; no other metacharacter; case-sensitive. An invalid pattern or path
// matches nothing. Time is O(len(pattern segments) * len(path segments)) plus segment matching.
func MatchPath(pattern, path string) bool {
	if !validPattern(pattern) || !validPath(path) {
		return false
	}
	dir := strings.HasSuffix(pattern, "/")
	pat := strings.Split(strings.TrimSuffix(pattern, "/"), "/")
	segs := strings.Split(path, "/")
	// reach[j] after processing pattern segment i: pat[:i] matches segs[:j].
	reach := make([]bool, len(segs)+1)
	reach[0] = true
	for _, p := range pat {
		next := make([]bool, len(segs)+1)
		for j, ok := range reach {
			if !ok {
				continue
			}
			if p == "**" {
				for k := j; k <= len(segs); k++ {
					next[k] = true
				}
			} else if j < len(segs) && matchSegment(p, segs[j]) {
				next[j+1] = true
			}
		}
		reach = next
	}
	if !dir {
		return reach[len(segs)]
	}
	for k := 1; k < len(segs); k++ {
		if reach[k] {
			return true
		}
	}
	return false
}

// matchSegment matches one segment against a pattern whose only metacharacter is "*".
func matchSegment(p, s string) bool {
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case pi < len(p) && p[pi] == s[si]:
			pi++
			si++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
