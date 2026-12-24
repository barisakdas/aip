package structural

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

var bom = []byte{0xEF, 0xBB, 0xBF}

// isControl reports the D3a set: C0 except TAB, LF and CR; DEL; C1.
func isControl(r rune) bool {
	return r <= 0x08 || r == 0x0B || r == 0x0C || (r >= 0x0E && r <= 0x1F) || (r >= 0x7F && r <= 0x9F)
}

func lineOf(text string, index int) int { return strings.Count(text[:index], "\n") + 1 }

// Decode applies stage 1 to the whole file before any YAML parsing: D3.3 size, D3.2 BOM and strict
// UTF-8, then P6 lone CR, D3a control characters and D3b line separators, each scan over the whole text.
func Decode(data []byte) (string, error) {
	if len(data) > MaxFile {
		return "", rejectf("D3-SIZE", "file")
	}
	if bytes.HasPrefix(data, bom) {
		return "", rejectf("D3-BOM", "byte 0")
	}
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			return "", rejectf("D3-UTF8", "byte %d", i)
		}
		i += size
	}
	text := string(data)
	for i := 0; i < len(text); i++ {
		if text[i] == '\r' && (i+1 == len(text) || text[i+1] != '\n') {
			return "", rejectf("D3-LONE-CR", "line %d, U+000D", lineOf(text, i))
		}
	}
	for i, r := range text {
		if isControl(r) {
			return "", rejectf("D3-CONTROL", "line %d, U+%04X", lineOf(text, i), r)
		}
	}
	for i, r := range text {
		if r == 0x2028 || r == 0x2029 {
			return "", rejectf("D3-LINESEP", "line %d, U+%04X", lineOf(text, i), r)
		}
	}
	return text, nil
}

// splitLines keeps terminators; only LF (and so CRLF) ends a line (D1.2, P6).
func splitLines(text string) []string {
	var lines []string
	for len(text) > 0 {
		i := strings.IndexByte(text, '\n')
		if i < 0 {
			lines = append(lines, text)
			break
		}
		lines = append(lines, text[:i+1])
		text = text[i+1:]
	}
	return lines
}

func isFrontMatterFence(line string) bool { return line == "---\n" || line == "---\r\n" }

// SplitFrontMatter applies P5: the first line must be exactly "---" plus LF or CRLF, and the first
// later such line closes the front matter. It returns the YAML text and the Markdown body.
func SplitFrontMatter(text string) (string, string, error) {
	lines := splitLines(text)
	if len(lines) == 0 || !isFrontMatterFence(lines[0]) {
		return "", "", rejectf("D3-FM-OPEN", "line 1")
	}
	for i := 1; i < len(lines); i++ {
		if isFrontMatterFence(lines[i]) {
			return strings.Join(lines[1:i], ""), strings.Join(lines[i+1:], ""), nil
		}
	}
	return "", "", rejectf("D3-FM-CLOSE", "line %d", len(lines))
}
