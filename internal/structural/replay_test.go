package structural

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestReplayFuzzCorpus replays a native-fuzzing corpus directory (AIP_B03_FUZZ_DIR, entries in the
// "go test fuzz v1" format) and reports the slowest inputs. Without the variable it is skipped.
func TestReplayFuzzCorpus(t *testing.T) {
	dir := os.Getenv("AIP_B03_FUZZ_DIR")
	if dir == "" {
		t.Skip("not_run: AIP_B03_FUZZ_DIR is not set")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	type timing struct {
		name  string
		bytes int
		ms    float64
	}
	var times []timing
	for _, e := range entries {
		raw := string(mustRead(t, filepath.Join(dir, e.Name())))
		lines := strings.Split(strings.TrimSpace(raw), "\n")
		if len(lines) != 3 || !strings.HasPrefix(lines[1], "[]byte(") {
			t.Fatalf("%s: unexpected corpus format", e.Name())
		}
		data, err := strconv.Unquote(strings.TrimSuffix(strings.TrimPrefix(lines[1], "[]byte("), ")"))
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		form := FormYAML
		if lines[2] == "bool(true)" {
			form = FormMarkdown
		}
		start := time.Now()
		for range 5 {
			_, _, _ = LoadArtifact([]byte(data), form)
		}
		times = append(times, timing{e.Name(), len(data), float64(time.Since(start).Microseconds()) / 5000})
	}
	sort.Slice(times, func(a, b int) bool { return times[a].ms > times[b].ms })
	for _, x := range times[:min(5, len(times))] {
		t.Logf("%s %6d B %8.3f ms", x.name, x.bytes, x.ms)
	}
	t.Logf("%d inputs replayed", len(times))
}
