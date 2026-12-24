package structural

import (
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

var (
	errLine         = regexp.MustCompile(`^yaml: line (\d+): `)
	surrogateEscape = regexp.MustCompile(`\\u[dD][89a-fA-F][0-9a-fA-F]{2}|\\U0000[dD][89a-fA-F][0-9a-fA-F]{2}`)
	errParserPanic  = errors.New("parser failure")
)

// walker screens one parsed document in the order the reference harness reads parser events: every
// event is counted first (D3-EVENTS), then checked by type. Nothing is constructed by the library.
type walker struct {
	src      *source
	count    int
	depth    int
	spans    [][2]int   // D3c-allowed byte ranges
	flowPair *yaml.Node // the single-pair mapping being read inside a flow sequence, if any
}

func (w *walker) event() error {
	w.count++
	if w.count > MaxEvents {
		return rejectf("D3-EVENTS", "event %d", w.count)
	}
	return nil
}

// props applies the D3.4 node-property checks: anchor first, then any explicit tag. The parser drops
// the non-specific tag "!", so a node starting at '!' also counts as tagged.
func (w *walker) props(n *yaml.Node) error {
	if n.Anchor != "" || w.src.at(n) == '&' {
		return rejectf("D3-ANCHOR", "line %d", n.Line)
	}
	if n.Style&yaml.TaggedStyle != 0 || w.src.at(n) == '!' {
		return rejectf("D3-TAG", "line %d", n.Line)
	}
	return nil
}

func isPlain(n *yaml.Node) bool {
	return n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) == 0
}

// scalarSpan applies the block-scalar scanner checks (before the event, as the scanner would) and
// records the D3c span of quoted and block scalars.
func (w *walker) scalarSpan(n *yaml.Node, parentIndent int) error {
	if c := w.src.at(n); c == '&' || c == '!' {
		return nil // rejected by props right after
	}
	switch {
	case n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
		return w.blockSpan(n, parentIndent)
	case n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0:
		return w.quotedSpan(n)
	}
	return nil
}

func escapePointer(token string) string {
	return strings.ReplaceAll(strings.ReplaceAll(token, "~", "~0"), "/", "~1")
}

// childIndent is the block indentation the scanner uses for children of a collection node.
func childIndent(n *yaml.Node, parentIndent int) int {
	if n.Style&yaml.FlowStyle != 0 {
		return parentIndent
	}
	return n.Column - 1
}

func (w *walker) value(n *yaml.Node, pointer string, parentIndent int, root bool) (any, error) {
	switch n.Kind {
	case yaml.AliasNode:
		if err := w.event(); err != nil {
			return nil, err
		}
		return nil, rejectf("D3-ALIAS", "line %d", n.Line)
	case yaml.ScalarNode:
		if err := w.scalarSpan(n, parentIndent); err != nil {
			return nil, err
		}
		if err := w.event(); err != nil {
			return nil, err
		}
		if err := w.props(n); err != nil {
			return nil, err
		}
		if root {
			return nil, rejectf("D3-ROOT", "line %d", n.Line)
		}
		if err := checkScalar(n.Value, pointer); err != nil {
			return nil, err
		}
		return resolve(n.Value, isPlain(n), pointer)
	case yaml.MappingNode, yaml.SequenceNode:
		if err := w.event(); err != nil {
			return nil, err
		}
		if err := w.props(n); err != nil {
			return nil, err
		}
		w.depth++
		if w.depth > MaxDepth {
			return nil, rejectf("D3-DEPTH", "line %d", n.Line)
		}
		if root && n.Kind != yaml.MappingNode {
			return nil, rejectf("D3-ROOT", "line %d", n.Line)
		}
		indent := childIndent(n, parentIndent)
		var out any
		if n.Kind == yaml.MappingNode {
			m := map[string]any{}
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, err := w.key(n.Content[i], pointer, m, indent)
				if err != nil {
					return nil, err
				}
				if n == w.flowPair {
					if err := w.flowPairValue(n.Content[i]); err != nil {
						return nil, err
					}
				}
				v, err := w.value(n.Content[i+1], pointer+"/"+escapePointer(k), indent, false)
				if err != nil {
					return nil, err
				}
				m[k] = v
			}
			out = m
		} else {
			l := []any{}
			for i, c := range n.Content {
				if n.Style&yaml.FlowStyle != 0 && c.Kind == yaml.MappingNode && w.src.at(c) != '{' {
					w.flowPair = c // a single-pair mapping written directly in a flow sequence
				}
				v, err := w.value(c, pointer+"/"+strconv.Itoa(i), indent, false)
				if err != nil {
					return nil, err
				}
				l = append(l, v)
			}
			out = l
		}
		if err := w.event(); err != nil {
			return nil, err
		}
		w.depth--
		return out, nil
	}
	return nil, rejectf("D3-SYNTAX", "line %d", n.Line)
}

// key applies D3.4 and P16 to a mapping key: no aliases or collections; a scalar key passes the scalar
// checks, is not "<<", is a plain string when plain, and is not a duplicate (exact string).
func (w *walker) key(n *yaml.Node, parent string, seen map[string]any, parentIndent int) (string, error) {
	switch n.Kind {
	case yaml.AliasNode:
		if err := w.event(); err != nil {
			return "", err
		}
		return "", rejectf("D3-ALIAS", "line %d", n.Line)
	case yaml.ScalarNode:
		if err := w.scalarSpan(n, parentIndent); err != nil {
			return "", err
		}
		if err := w.event(); err != nil {
			return "", err
		}
		if err := w.props(n); err != nil {
			return "", err
		}
		pointer := parent + "/" + escapePointer(n.Value)
		if err := checkScalar(n.Value, pointer); err != nil {
			return "", err
		}
		if n.Value == "<<" {
			return "", rejectf("D3-MERGE", "%s", pointer)
		}
		if isPlain(n) && classify(n.Value) != kindStr {
			return "", rejectf("D3-KEY", "%s", pointer)
		}
		if _, dup := seen[n.Value]; dup {
			return "", rejectf("D3-DUPKEY", "%s", pointer)
		}
		return n.Value, nil
	}
	if err := w.event(); err != nil {
		return "", err
	}
	if err := w.props(n); err != nil {
		return "", err
	}
	return "", rejectf("D3-KEY", "line %d", n.Line)
}

func decodeNext(dec *yaml.Decoder, n *yaml.Node) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errParserPanic
		}
	}()
	return dec.Decode(n)
}

// syntaxReject maps a parser error. Errors that stand for a check the reference makes at an event keep
// that check's code: an undefined alias (D3-ALIAS), a surrogate escape (D3-SURROGATE) and the parser's
// own nesting limit (D3-DEPTH). Everything else is D3-SYNTAX.
func syntaxReject(err error, src *source) error {
	msg := err.Error()
	line := 0
	if m := errLine.FindStringSubmatch(msg); m != nil {
		line, _ = strconv.Atoi(m[1])
	}
	where := "stream"
	if line > 0 {
		where = "line " + strconv.Itoa(line)
	}
	switch {
	case strings.Contains(msg, "unknown anchor"):
		return &Reject{Code: "D3-ALIAS", Where: where}
	case strings.Contains(msg, "exceeded max depth"):
		return &Reject{Code: "D3-DEPTH", Where: where}
	case strings.Contains(msg, "found invalid Unicode character escape code"):
		from := 0
		if line > 0 && line <= len(src.starts) {
			from = src.starts[line-1]
		}
		if surrogateEscape.MatchString(src.text[from:]) {
			return &Reject{Code: "D3-SURROGATE", Where: where}
		}
	}
	return &Reject{Code: "D3-SYNTAX", Where: where}
}

// errLineOf returns the line a parser error names, or a value past every line when it names none.
func errLineOf(err error) int {
	if m := errLine.FindStringSubmatch(err.Error()); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return int(^uint(0) >> 1)
}

var (
	yamlDirective = regexp.MustCompile(`^%YAML +([0-9]+)\.[0-9]+(?: +(?:#.*)?)?$`)
	tagDirective  = regexp.MustCompile(`^%TAG +(![0-9A-Za-z_-]*!|!) +[-;/?:@&=+$,_.!~*'()\[\]%0-9A-Za-z]+(?: +(?:#.*)?)?$`)
	directiveName = regexp.MustCompile(`^%([0-9A-Za-z_-]+)(?: .*)?$`)
)

// documentStart reads the stream prologue the way the reference parser does before its first
// document-start event, so P3/P4 are decided before any document content is parsed: blank and comment
// lines are skipped; column-0 "%" lines are directives; a column-0 "---" starts an explicit document;
// anything else starts an implicit one. A %YAML or %TAG directive is D3-DIRECTIVE; an explicit start is
// D3-DOCSTART unless it is line 1 of a standalone file. Directives the reference parser rejects
// (malformed, duplicate, a version other than 1.x, or no following "---") are D3-SYNTAX. It returns the
// line of an allowed explicit start, or 0.
func documentStart(text string, standalone bool) (int, error) {
	directive, sawDirective := 0, false
	yamlSeen, handles := false, map[string]bool{}
	for i, line := range splitLines(text) {
		n := i + 1
		body := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		trimmed := strings.TrimLeft(body, " ")
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
			continue
		case isDocMarker(body, "---"):
			if directive > 0 {
				return 0, rejectf("D3-DIRECTIVE", "line %d", directive)
			}
			if !standalone || n != 1 {
				return 0, rejectf("D3-DOCSTART", "line %d", n)
			}
			return n, nil
		case strings.HasPrefix(body, "%"):
			sawDirective = true
			m := directiveName.FindStringSubmatch(body)
			if m == nil {
				return 0, rejectf("D3-SYNTAX", "line %d", n)
			}
			switch m[1] {
			case "YAML":
				v := yamlDirective.FindStringSubmatch(body)
				if v == nil || yamlSeen || strings.TrimLeft(v[1], "0") != "1" {
					return 0, rejectf("D3-SYNTAX", "line %d", n)
				}
				yamlSeen = true
			case "TAG":
				v := tagDirective.FindStringSubmatch(body)
				if v == nil || handles[v[1]] {
					return 0, rejectf("D3-SYNTAX", "line %d", n)
				}
				handles[v[1]] = true
			default:
				continue // a reserved directive: read and ignored
			}
			if directive == 0 {
				directive = n
			}
		default:
			if sawDirective {
				return 0, rejectf("D3-SYNTAX", "line %d", n)
			}
			return 0, nil
		}
	}
	if sawDirective {
		return 0, rejectf("D3-SYNTAX", "stream")
	}
	return 0, nil
}

// ParseYAML applies stages 3 to 5 to YAML text: one document whose root is a mapping, screened in event
// order, converted with A4 scalar resolution, then the D3c TAB rule. standalone allows an explicit
// "---" on the first line of a standalone YAML file (P4).
func ParseYAML(text string, standalone bool) (map[string]any, error) {
	src := newSource(text)
	marks := scanMarkers(text)
	w := &walker{src: src}
	dec := yaml.NewDecoder(strings.NewReader(text))

	start, err := documentStart(text, standalone)
	if err != nil {
		return nil, err
	}

	var doc yaml.Node
	err = decodeNext(dec, &doc)
	if errors.Is(err, io.EOF) { // stream start and end only
		for range 2 {
			if err := w.event(); err != nil {
				return nil, err
			}
		}
		if err := checkTabs(text, nil); err != nil {
			return nil, err
		}
		return nil, rejectf("D3-ROOT", "stream")
	}
	if err != nil {
		return nil, syntaxReject(err, src)
	}

	for range 2 { // stream start, document start
		if err := w.event(); err != nil {
			return nil, err
		}
	}
	rootLine := doc.Line
	if len(doc.Content) > 0 {
		rootLine = doc.Content[0].Line
	}

	if len(doc.Content) == 0 {
		if err := w.event(); err != nil {
			return nil, err
		}
		return nil, rejectf("D3-ROOT", "line %d", doc.Line)
	}
	v, err := w.value(doc.Content[0], "", -1, true)
	if err != nil {
		return nil, err
	}
	instance := v.(map[string]any)

	if err := w.event(); err != nil { // document end
		return nil, err
	}
	begin := start
	if begin == 0 {
		begin = rootLine
	}
	next := firstAfter(marks.dashes, begin)
	if dot := firstAfter(marks.dots, begin); dot > 0 && (next == 0 || dot < next) {
		return nil, rejectf("D3-DOCEND", "line %d", dot)
	}

	var doc2 yaml.Node
	err = decodeNext(dec, &doc2)
	switch {
	case errors.Is(err, io.EOF):
		if err := w.event(); err != nil { // stream end
			return nil, err
		}
	case err == nil || (next > 0 && errLineOf(err) >= next):
		if err := w.event(); err != nil { // second document start
			return nil, err
		}
		return nil, rejectf("D3-MULTIDOC", "line %d", max(next, doc2.Line))
	default:
		return nil, syntaxReject(err, src)
	}

	if err := checkTabs(text, w.spans); err != nil {
		return nil, err
	}
	return instance, nil
}
