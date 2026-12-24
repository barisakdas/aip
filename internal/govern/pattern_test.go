package govern

import (
	"strings"
	"testing"
)

func TestMatchPath(t *testing.T) {
	cases := []struct {
		pattern, path string
		want          bool
	}{
		{"docs/", "docs/a.md", true},
		{"docs/", "docs/x/y/z.md", true},
		{"docs/", "docs", false},
		{"docs/", "docsx/a.md", false},
		{"docs/", "x/docs/a.md", false},
		{"docs", "docs", true},
		{"docs", "docs/a.md", false},
		{"src/auth/", "src/auth/login.go", true},
		{"src/auth/", "src/authz/login.go", false},
		{"*.md", "README.md", true},
		{"*.md", "docs/README.md", false},
		{"*", "a", true},
		{"*", "a/b", false},
		{"a*b", "ab", true},
		{"a*b", "axxb", true},
		{"a*b", "axxbc", false},
		{"a*b*c", "abbbc", true},
		{"a*b*c", "acb", false},
		{"**", "a", true},
		{"**", "a/b/c", true},
		{"**/migrations/**", "migrations", true},
		{"**/migrations/**", "db/migrations/1.sql", true},
		{"**/migrations/**", "a/b/migrations/c/d", true},
		{"**/migrations/**", "db/migration/1.sql", false},
		{"src/**/test.go", "src/test.go", true},
		{"src/**/test.go", "src/a/b/test.go", true},
		{"src/**/test.go", "src/a/b/test.go.bak", false},
		{"src/**/", "src/a", true},
		{"src/**/", "src", false},
		{"src/*/", "src/a/b", true},
		{"src/*/", "src/a", false},
		{"0/**/", "0/**", true},
		{"Docs/", "docs/a.md", false},
		{"a?b", "a?b", true},
		{"a?b", "axb", false},
		{"[ab]", "a", false},
		{"[ab]", "[ab]", true},
		// Invalid patterns and paths match nothing.
		{"", "a", false},
		{"/", "a", false},
		{"/docs/", "docs/a", false},
		{"docs//", "docs/a", false},
		{"a/**b", "a/xb", false},
		{"./a", "a", false},
		{"a\\b", "a\\b", false},
		{"docs/", "docs/../etc", false},
		{"**", "", false},
		{"**", "/a", false},
		{"**", "a/", false},
		{"**", "a//b", false},
		{"**", "./a", false},
	}
	for _, c := range cases {
		if got := MatchPath(c.pattern, c.path); got != c.want {
			t.Errorf("MatchPath(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func FuzzMatchPath(f *testing.F) {
	for _, s := range [][2]string{{"docs/", "docs/a"}, {"**/m/**", "a/m/b"}, {"a*b*", "aXbY"}, {"**/**/**", "a/b"}, {"*/", "a/b"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, pattern, path string) {
		got := MatchPath(pattern, path)
		if got && (!validPattern(pattern) || !validPath(path)) {
			t.Fatalf("invalid input matched: %q %q", pattern, path)
		}
		// A literal valid path always matches itself unless it carries a metacharacter.
		if validPath(path) && validPattern(path) && !MatchPath(path, path) {
			t.Fatalf("path does not match itself: %q", path)
		}
		// A literal directory pattern never matches the directory itself. ("0/**/" does match the path
		// "0/**", which lies below "0".)
		if validPath(path) && !strings.Contains(path, "*") && MatchPath(path+"/", path) {
			t.Fatalf("directory pattern matched itself: %q", path)
		}
	})
}
