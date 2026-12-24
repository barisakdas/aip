package p1contracts

// PP-14, measurable part: an early limit breach followed by huge trailing input is rejected
// without reading or allocating past the limit, and a maximal valid artifact parses within a
// recorded allocation bound. These are observations on one engine (Go), not budgets; the
// OS-isolation part of PP-14 and the Python engine are not covered here.

import (
	"runtime"
	"strings"
	"testing"
)

// overLimit is one byte past FileLimit followed by 16 MiB of trailing input.
func overLimit() []byte {
	return []byte("{" + strings.Repeat(" ", FileLimit) + strings.Repeat("x", 16<<20))
}

// maxValid is a valid object of exactly FileLimit bytes: 15 members whose string values are
// each at the scalar limit, padded with trailing whitespace.
func maxValid(t testing.TB) []byte {
	t.Helper()
	var b strings.Builder
	b.WriteString("{")
	for i := 0; i < 15; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`"k` + string(rune('a'+i)) + `":"` + strings.Repeat("v", ScalarLimit) + `"`)
	}
	b.WriteString("}")
	if b.Len() > FileLimit {
		t.Fatalf("maximal artifact is %d bytes", b.Len())
	}
	b.WriteString(strings.Repeat(" ", FileLimit-b.Len()))
	data := []byte(b.String())
	if code, _ := Parse(data); code != OK {
		t.Fatalf("maximal artifact: %s", code)
	}
	return data
}

func TestPP14EarlyLimitBreach(t *testing.T) {
	data := overLimit()
	if code, root := Parse(data); code != CodeFileLimit || root != nil {
		t.Fatalf("got %s", code)
	}
	if allocs := testing.AllocsPerRun(20, func() { Parse(data) }); allocs != 0 {
		t.Fatalf("over-limit input allocated %v times per parse", allocs)
	}
}

// allocBytesPerParse is the recorded ceiling for a maximal valid artifact: 32 times its size.
// The measured value is in the IC-02 revision 3 run 3 evidence.
const allocBytesPerParse = 32 * FileLimit

func TestPP14BoundedAllocation(t *testing.T) {
	data := maxValid(t)
	const runs = 20
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < runs; i++ {
		Parse(data)
	}
	runtime.ReadMemStats(&after)
	if per := (after.TotalAlloc - before.TotalAlloc) / runs; per > allocBytesPerParse {
		t.Fatalf("maximal artifact allocated %d bytes per parse, ceiling %d", per, allocBytesPerParse)
	}
}

func BenchmarkParseOverLimit(b *testing.B) {
	data := overLimit()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		Parse(data)
	}
}

func BenchmarkParseMaxValid(b *testing.B) {
	data := maxValid(b)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		Parse(data)
	}
}
