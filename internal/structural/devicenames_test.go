package structural

import (
	"fmt"
	"strings"
	"testing"
)

// devicePathOutcome validates path in one D4 portable-path position of the embedded S6 catalog:
// requiredChecks[0].path (common local) or riskPolicy.path under .ai/standards/ (common standardsLocal).
func devicePathOutcome(t *testing.T, cat *Catalog, path string, standards bool) Outcome {
	t.Helper()
	checks, risk := path, "risk.md"
	if standards {
		checks, risk = "checks/c.yaml", path
	}
	instance := map[string]any{
		"schemaVersion":   "aip-project-config-1",
		"protocolVersion": "aip-core-1",
		"profile":         "lite",
		"scope":           "s",
		"requiredChecks":  []any{map[string]any{"kind": "local", "path": checks}},
		"riskPolicy":      map[string]any{"kind": "local", "path": ".ai/standards/" + risk},
	}
	out, err := cat.Validate(instance, "project-config")
	if err != nil {
		t.Fatalf("%q: %v", path, err)
	}
	return out
}

// devicePlacements puts a basename in the segment positions D4a rule 2 names: bare, with an extension, with a
// multi-part extension, as a directory and as a middle segment.
func devicePlacements(name string) []string {
	return []string{name, name + ".md", name + ".tar.gz", name + "/x.md", "a/" + name, "a/" + name + ".md/b.md"}
}

// TestD4aDeviceNames asserts B01-D4a: exactly CON, PRN, AUX, NUL, COM1-COM9 and LPT1-LPT9 are reserved, matched
// case-insensitively on the name before the first "."; COM0 and LPT0 (and COM10, LPT10 and names that only start
// with a device name) are ordinary names; the superscript-digit forms and CONIN$/CONOUT$ are rejected by the D4
// character set.
func TestD4aDeviceNames(t *testing.T) {
	cat := loadTestCatalog(t)
	reserved := []string{"CON", "PRN", "AUX", "NUL"}
	for d := 1; d <= 9; d++ {
		reserved = append(reserved, fmt.Sprintf("COM%d", d), fmt.Sprintf("LPT%d", d))
	}
	ordinary := []string{"COM0", "LPT0", "COM10", "LPT10", "COM00", "LPT01", "CONSOLE", "NULL", "AUXILIARY", "PRNX", "XCON"}
	// Not ASCII or "$": outside the D4 character set (D4a rule 4).
	excluded := []string{"CONIN$", "CONOUT$"}
	for _, sup := range []rune{0xb9, 0xb2, 0xb3} { // superscript one, two and three
		excluded = append(excluded, "COM"+string(sup), "LPT"+string(sup))
	}

	spellings := func(name string) []string {
		return []string{name, strings.ToLower(name), strings.ToUpper(name[:1]) + strings.ToLower(name[1:])}
	}
	for _, standards := range []bool{false, true} {
		check := func(name string, wantValid bool) {
			for _, spelled := range spellings(name) {
				for _, p := range devicePlacements(spelled) {
					out := devicePathOutcome(t, cat, p, standards)
					switch {
					case wantValid && out.Result != "ok":
						t.Errorf("standards=%v %q: got %+v, want ok", standards, p, out)
					case !wantValid && (out.Result != "invalid" || !contains(out.Keywords, "pattern")):
						t.Errorf("standards=%v %q: got %+v, want invalid by pattern", standards, p, out)
					}
				}
			}
		}
		for _, name := range reserved {
			check(name, false)
		}
		for _, name := range excluded {
			check(name, false)
		}
		for _, name := range ordinary {
			check(name, true)
		}
	}
}
