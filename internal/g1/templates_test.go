package g1

import (
	"os"
	"testing"

	"github.com/barisakdas/aip/internal/structural"
)

// TestTemplatesValidate checks that the shipped candidate templates are schema-valid.
func TestTemplatesValidate(t *testing.T) {
	cases := []struct{ file, token string }{
		{"../../templates/g1/policy/aip-governance.yaml", "g1-policy-1"},
		{"../../templates/g1/change/change.yaml", "g1-change-1"},
	}
	for _, c := range cases {
		t.Run(c.token, func(t *testing.T) {
			data, err := os.ReadFile(c.file)
			if err != nil {
				t.Fatal(err)
			}
			instance, _, err := structural.LoadArtifact(data, structural.FormYAML)
			if err != nil {
				t.Fatalf("parse %s: %v", c.file, err)
			}
			diags, err := Validate(c.token, instance)
			if err != nil {
				t.Fatalf("validate %s: %v", c.file, err)
			}
			for _, d := range diags {
				t.Errorf("%s: %s at %s (%s)", c.file, d.Keyword, d.InstancePath, d.SchemaPath)
			}
		})
	}
}
