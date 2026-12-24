package structural

import (
	"sort"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// source maps parser positions (1-based line, 1-based character column) to byte offsets. A lookup is
// O(1): ASCII lines map columns to bytes directly, and other lines get a rune-offset table once.
type source struct {
	text   string
	starts []int
	ascii  []bool        // the line holds only ASCII bytes
	runes  map[int][]int // per non-ASCII line: the byte offset of each rune, then the line end
}

func newSource(text string) *source {
	s := &source{text: text, starts: []int{0}, ascii: []bool{true}, runes: map[int][]int{}}
	for i := 0; i < len(text); i++ {
		switch {
		case text[i] == '\n':
			s.starts = append(s.starts, i+1)
			s.ascii = append(s.ascii, true)
		case text[i] >= utf8.RuneSelf:
			s.ascii[len(s.ascii)-1] = false
		}
	}
	return s
}

// offset returns the byte offset of a parser position, or -1 when it lies outside the text. A column
// may name the position just past the line's last character (its LF, or the end of the text).
func (s *source) offset(line, column int) int {
	if line < 1 || line > len(s.starts) || column < 1 {
		return -1
	}
	start, end := s.starts[line-1], len(s.text)
	if line < len(s.starts) {
		end = s.starts[line] - 1
	}
	if s.ascii[line-1] {
		if i := start + column - 1; i <= end {
			return i
		}
		return -1
	}
	table, ok := s.runes[line]
	if !ok {
		for i := start; i < end; {
			table = append(table, i)
			_, size := utf8.DecodeRuneInString(s.text[i:end])
			i += size
		}
		table = append(table, end)
		s.runes[line] = table
	}
	if column-1 < len(table) {
		return table[column-1]
	}
	return -1
}

// at returns the byte at a node's start position, or 0.
func (s *source) at(n *yaml.Node) byte {
	if i := s.offset(n.Line, n.Column); i >= 0 && i < len(s.text) {
		return s.text[i]
	}
	return 0
}

// markers are the 1-based lines that hold a column-0 document marker. After a successful parse such
// a "---" or "..." line can only be a marker: the parser ends block and plain scalars there and
// rejects it inside quoted scalars.
type markers struct {
	dashes, dots []int
}

func isDocMarker(body, marker string) bool {
	return strings.HasPrefix(body, marker) && (len(body) == 3 || body[3] == ' ' || body[3] == '\t')
}

func scanMarkers(text string) markers {
	var m markers
	for i, line := range splitLines(text) {
		body := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		switch {
		case isDocMarker(body, "---"):
			m.dashes = append(m.dashes, i+1)
		case isDocMarker(body, "..."):
			m.dots = append(m.dots, i+1)
		}
	}
	return m
}

func firstAfter(lines []int, after int) int {
	for _, l := range lines {
		if l > after {
			return l
		}
	}
	return 0
}

// quotedRange returns the byte range of a quoted scalar from its opening to past its closing quote, as
// the pinned parser's token marks do, or ok=false when the positions disagree with the text.
func (s *source) quotedRange(n *yaml.Node) (start, end int, ok bool) {
	text := s.text
	start = s.offset(n.Line, n.Column)
	quote := byte('"')
	if n.Style&yaml.SingleQuotedStyle != 0 {
		quote = '\''
	}
	if start < 0 || start >= len(text) || text[start] != quote {
		return 0, 0, false
	}
	for i := start + 1; i < len(text); i++ {
		switch {
		case quote == '\'' && text[i] == '\'':
			if i+1 < len(text) && text[i+1] == '\'' {
				i++
				continue
			}
			return start, i + 1, true
		case quote == '"' && text[i] == '\\':
			i++
		case quote == '"' && text[i] == '"':
			return start, i + 1, true
		}
	}
	return 0, 0, false
}

// quotedSpan records where D3c allows a raw TAB in a quoted scalar. It also rejects the double-quoted
// escape "\'": YAML 1.2 does not define it and the reference rejects it, but go-yaml decodes it.
func (w *walker) quotedSpan(n *yaml.Node) error {
	start, end, ok := w.src.quotedRange(n)
	if !ok {
		return rejectf("D3-SYNTAX", "line %d", n.Line) // fail closed
	}
	if n.Style&yaml.DoubleQuotedStyle != 0 {
		text := w.src.text
		for i := start + 1; i < end-1; i++ {
			if text[i] != '\\' {
				continue
			}
			if text[i+1] == '\'' {
				return rejectf("D3-SYNTAX", "line %d", lineOf(text, i))
			}
			i++ // skip the escaped character
		}
	}
	w.spans = append(w.spans, [2]int{start, end})
	return nil
}

// flowPairValue mirrors the pinned parser's YAML 1.2 rule for a single-pair mapping written directly
// in a flow sequence: ':' indicates the value only when a space or line end follows it. go-yaml also
// accepts a quoted key directly followed by ':' and a non-space (["a":b]); the reference rejects it.
func (w *walker) flowPairValue(key *yaml.Node) error {
	if key.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) == 0 {
		return nil
	}
	_, i, ok := w.src.quotedRange(key)
	if !ok {
		return rejectf("D3-SYNTAX", "line %d", key.Line)
	}
	text := w.src.text
	for i < len(text) {
		switch c := text[i]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == '#' && i > 0 && strings.ContainsRune(" \t\r\n", rune(text[i-1])):
			for i < len(text) && text[i] != '\n' {
				i++
			}
		default:
			if c == ':' && i+1 < len(text) && !strings.ContainsRune(" \t\r\n", rune(text[i+1])) {
				return rejectf("D3-SYNTAX", "line %d", key.Line)
			}
			return nil
		}
	}
	return nil
}

func lineBreakAt(text string, i int) int {
	if strings.HasPrefix(text[i:], "\r\n") {
		return 2
	}
	if i < len(text) && text[i] == '\n' {
		return 1
	}
	return 0
}

// blockBreaks consumes up to indent spaces and any following empty lines, starting at a line start.
// It returns the position after the last consumed line break and the position and column reached.
func blockBreaks(text string, i, indent int) (end, pos, col int) {
	end, col = i, 0
	for col < indent && i < len(text) && text[i] == ' ' {
		i++
		col++
	}
	for i < len(text) && lineBreakAt(text, i) > 0 {
		i += lineBreakAt(text, i)
		end, col = i, 0
		for col < indent && i < len(text) && text[i] == ' ' {
			i++
			col++
		}
	}
	return end, i, col
}

// blockSpan mirrors the pinned parser's block-scalar scanner (ruamel.yaml 0.18.6 scan_block_scalar)
// on the source text. It rejects what that scanner rejects and the patched go-yaml accepts: a TAB or
// other non-space after the indicators, an indentation indicator 0, and an auto-detected scalar whose
// first leading empty line holds spaces and a later leading line is more indented. It records the
// content span, after the header line, where D3c allows a raw TAB.
func (w *walker) blockSpan(n *yaml.Node, parentIndent int) error {
	text := w.src.text
	fail := rejectf("D3-SYNTAX", "line %d", n.Line)
	i := w.src.offset(n.Line, n.Column)
	if i < 0 || i >= len(text) || (text[i] != '|' && text[i] != '>') {
		return fail // positions disagree with the text: fail closed
	}
	i++
	increment := 0
	digit := func() bool {
		if i < len(text) && text[i] >= '0' && text[i] <= '9' {
			increment = int(text[i] - '0')
			i++
			return true
		}
		return false
	}
	if i < len(text) && (text[i] == '+' || text[i] == '-') {
		i++
		if digit() && increment == 0 {
			return fail
		}
	} else if digit() {
		if increment == 0 {
			return fail
		}
		if i < len(text) && (text[i] == '+' || text[i] == '-') {
			i++
		}
	}
	if i < len(text) && text[i] != ' ' && lineBreakAt(text, i) == 0 {
		return fail
	}
	for i < len(text) && text[i] == ' ' {
		i++
	}
	if i < len(text) && text[i] == '#' {
		for i < len(text) && text[i] != '\n' && text[i] != '\r' {
			i++
		}
	}
	if i < len(text) && lineBreakAt(text, i) == 0 {
		return fail
	}
	if i < len(text) {
		i += lineBreakAt(text, i)
	}
	start := i
	minIndent := parentIndent + 1
	var indent, end, col int
	if increment == 0 {
		firstIndent, maxIndent := -1, 0
		end = i
		for i < len(text) && (text[i] == ' ' || lineBreakAt(text, i) > 0) {
			if text[i] == ' ' {
				i++
				col++
				if col > maxIndent {
					maxIndent = col
				}
				continue
			}
			if firstIndent < 0 {
				firstIndent = col
			}
			i += lineBreakAt(text, i)
			end, col = i, 0
		}
		if firstIndent > 0 && maxIndent > firstIndent {
			return fail
		}
		indent = max(minIndent, maxIndent)
	} else {
		indent = max(minIndent, 1) + increment - 1
		end, i, col = blockBreaks(text, i, indent)
	}
	for col == indent && i < len(text) {
		for i < len(text) && text[i] != '\n' && text[i] != '\r' {
			i++
		}
		if i < len(text) {
			i += lineBreakAt(text, i)
		}
		end, i, col = blockBreaks(text, i, indent)
		if minIndent == 0 && increment == 0 && col == 0 {
			rest := text[i:]
			if j := strings.IndexByte(rest, '\n'); j >= 0 {
				rest = rest[:j]
			}
			rest = strings.TrimSuffix(rest, "\r")
			if isDocMarker(rest, "---") || isDocMarker(rest, "...") {
				break
			}
		}
	}
	w.spans = append(w.spans, [2]int{start, end})
	return nil
}

// checkTabs applies D3c: a raw TAB is allowed only inside the recorded quoted and block-scalar spans.
func checkTabs(text string, spans [][2]int) error {
	if !strings.Contains(text, "\t") {
		return nil
	}
	sort.Slice(spans, func(a, b int) bool { return spans[a][0] < spans[b][0] })
	k := 0
	for i := 0; i < len(text); i++ {
		if text[i] != '\t' {
			continue
		}
		for k < len(spans) && spans[k][1] <= i {
			k++
		}
		if k == len(spans) || i < spans[k][0] {
			return rejectf("D3-SYNTAX", "line %d, U+0009 (D3c)", lineOf(text, i))
		}
	}
	return nil
}
