package structural

import (
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// adversarialInputs are 64 KiB-class inputs aimed at parser, screening and schema cost.
func adversarialInputs() map[string]string {
	fill := func(head, unit, tail string) string {
		var b strings.Builder
		b.WriteString(head)
		for i := 0; b.Len()+len(unit)+len(tail)+16 <= MaxFile; i++ {
			b.WriteString(strings.ReplaceAll(unit, "#", fmt.Sprint(i)))
		}
		b.WriteString(tail)
		return b.String()
	}
	valid := "schemaVersion: aip-project-config-1\nprotocolVersion: aip-core-1\nprofile: lite\n" +
		"requiredChecks:\n  - kind: local\n    path: checks/story-acceptance.yaml\n" +
		"riskPolicy:\n  kind: local\n  path: .ai/standards/risk-policy.md\n"
	head := valid[:strings.Index(valid, "requiredChecks")]
	n := (MaxFile - 16) / 2
	// Flow nodes at the far end of one 64 KiB line, so every node position lies far from the line start
	// (B03-S1 review R2).
	far := func(open, nodes, close string) string {
		return "k: " + open + strings.Repeat(" ", MaxFile-16-len(open)-len(nodes)-len(close)) + nodes + close + "\n"
	}
	var keys strings.Builder
	for i := 0; keys.Len() < 7000; i++ {
		fmt.Fprintf(&keys, "k%d: b, ", i)
	}
	wide := strings.Repeat(`"`+strings.Repeat("é", 2000)+`", `, 14)
	return map[string]string{
		"far-plain-nodes":        far("[", strings.Repeat("a,", 2030), "]"),
		"far-quoted-nodes":       far("[", strings.Repeat(`"a",`, 2030), "]"),
		"far-flow-keys":          far("{", keys.String(), "}"),
		"far-multibyte-nodes":    far("["+wide, strings.Repeat("a,", 2030), "]"),
		"flat-keys-events":       fill("", "k#: value #\n", ""),
		"flow-nesting-open":      "k: " + strings.Repeat("[", 2*n-8) + "\n",
		"flow-nesting-closed":    "k: " + strings.Repeat("[", n-4) + strings.Repeat("]", n-4) + "\n",
		"plain-multiline-root":   fill("", "#\n", ""),
		"block-nesting":          blockNesting(),
		"long-scalars":           fill("", "s#: "+strings.Repeat("y", MaxScalar)+"\n", ""),
		"quoted-tabs":            fill("", "k#: \""+strings.Repeat("a\t", 40)+"\"\n", ""),
		"block-scalar-lines":     fill("k: |\n", "  line #\n", ""),
		"many-documents":         fill("", "---\na: 1\n", ""),
		"aliases":                fill("a: &x 1\n", "b#: *x\n", ""),
		"comments-then-key":      fill("", "# comment #\n", "a: 1\n"),
		"comment-tabs":           fill("a: 1\n", "# \t\t\t\t\t\t\t\t\n", ""),
		"duplicate-late":         fill("", "k#: v\n", "k0: v\n"),
		"valid-long-scope":       valid + "scope: " + strings.Repeat("ab ", MaxScalar/3-1) + "z\n",
		"valid-whitespace-scope": valid + "scope: \"" + strings.Repeat("\\u2007 ", MaxScalar/8) + "x\"\n",
		"valid-flow-checks": head + "requiredChecks: [" + strings.Repeat("{kind: local, path: a/b.md}, ", 60) +
			"{kind: local, path: c.md}]\nriskPolicy: {kind: local, path: .ai/standards/risk-policy.md}\nscope: s\n",
	}
}

// blockNesting nests block mappings one space deeper per line until the file limit.
func blockNesting() string {
	var b strings.Builder
	for d := 0; b.Len()+d+4 <= MaxFile; d++ {
		b.WriteString(strings.Repeat(" ", d) + "k:\n")
	}
	return b.String()
}

// TestResourceMeasurements measures wall time and allocation per call for adversarial inputs. These
// are observations on one machine, not a resource-safety claim; the bounds below are only tripwires.
func TestResourceMeasurements(t *testing.T) {
	cat := loadTestCatalog(t)
	type row struct {
		Name    string
		Bytes   int
		Outcome string
		MeanMs  float64 // over all runs; the platform clock is too coarse for single calls
		MaxMs   float64 // slowest batch of batchRuns calls, per call
		AllocMB float64
		Mallocs uint64
	}
	inputs := adversarialInputs()
	names := make([]string, 0, len(inputs))
	for k := range inputs {
		names = append(names, k)
	}
	sort.Strings(names)
	const batches, batchRuns = 5, 10
	const runs = batches * batchRuns
	var rows []row
	for _, name := range names {
		data := []byte(inputs[name])
		if len(data) > MaxFile {
			t.Fatalf("%s: %d bytes exceeds the file limit", name, len(data))
		}
		outcome := ""
		var total, slowest time.Duration
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		for range batches {
			start := time.Now()
			for range batchRuns {
				instance, _, err := LoadArtifact(data, FormYAML)
				if err != nil {
					var r *Reject
					if !errors.As(err, &r) {
						t.Fatalf("%s: %v", name, err)
					}
					outcome = r.Code
					continue
				}
				out, err := cat.Validate(instance, "project-config")
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				outcome = "ok/" + out.Result
			}
			elapsed := time.Since(start)
			total += elapsed
			slowest = max(slowest, elapsed)
		}
		runtime.ReadMemStats(&m1)
		r := row{Name: name, Bytes: len(data), Outcome: outcome,
			MeanMs:  float64(total.Microseconds()) / 1000 / runs,
			MaxMs:   float64(slowest.Microseconds()) / 1000 / batchRuns,
			AllocMB: float64(m1.TotalAlloc-m0.TotalAlloc) / runs / 1e6, Mallocs: (m1.Mallocs - m0.Mallocs) / runs}
		rows = append(rows, r)
		t.Logf("%-24s %6d B  %-20s mean %7.3f ms  slowest batch %7.3f ms/call  %6.2f MB/call  %7d allocs/call",
			r.Name, r.Bytes, r.Outcome, r.MeanMs, r.MaxMs, r.AllocMB, r.Mallocs)
		if r.MaxMs > 2000 || r.AllocMB > 256 {
			t.Errorf("%s: over the tripwire (2 s, 256 MB per call)", name)
		}
	}
	if timeouts := cat.timeouts.Load(); timeouts != 0 {
		t.Errorf("%d regex timeouts", timeouts)
	}
	writeSummary(t, "resources", map[string]any{"runsPerInput": runs, "rows": rows,
		"note": "observations on one machine; not a resource-safety claim"})
}
