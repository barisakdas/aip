package p1contracts

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// TestReceiptNegativesHitOneBranchDefect proves that each receipt negative fails its intended
// oneOf branch (chosen by the fixture's documentType) with exactly one leaf error of the intended
// keyword, so the root oneOf failure cannot mask an unintended second defect. Positives must pass
// their branch with no error.
func TestReceiptNegativesHitOneBranchDefect(t *testing.T) {
	protocol := os.DirFS(protocolDir)
	raw, err := fs.ReadFile(protocol, "governance/p1/authority/schemas/authorization-receipt.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	branches := map[string]*jsonschema.Schema{}
	for i, b := range schema["oneOf"].([]any) {
		branch := b.(map[string]any)
		docType := branch["properties"].(map[string]any)["documentType"].(map[string]any)["const"].(string)
		branch["$schema"] = schema["$schema"]
		branch["$defs"] = schema["$defs"]
		data, _ := json.Marshal(branch)
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		c := jsonschema.NewCompiler()
		url := "urn:test:receipt-branch:" + string(rune('0'+i))
		if err := c.AddResource(url, doc); err != nil {
			t.Fatal(err)
		}
		if branches[docType], err = c.Compile(url); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct{ fixture, keyword string }{
		{"receipt-payload.positive", ""},
		{"receipt.no-human-semantic", ""},
		{"signed-receipt.positive", ""},
		{"receipt-payload.unknown-field", "additionalProperties"},
		{"receipt-payload.missing-version", "required"},
		{"signed-receipt.unknown-field", "additionalProperties"},
		{"signed-receipt.missing-version", "required"},
		{"receipt.unsigned", "const"},
	}
	for _, tc := range cases {
		data, err := fs.ReadFile(protocol, "governance/p1/authority/fixtures/"+tc.fixture+".json")
		if err != nil {
			t.Fatal(err)
		}
		inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		docType, _ := inst.(map[string]any)["documentType"].(string)
		branch, ok := branches[docType]
		if !ok {
			t.Fatalf("%s: unknown documentType %q", tc.fixture, docType)
		}
		var leaves []string
		var ve *jsonschema.ValidationError
		if err := branch.Validate(inst); errors.As(err, &ve) {
			var walk func(e *jsonschema.ValidationError)
			walk = func(e *jsonschema.ValidationError) {
				if len(e.Causes) == 0 {
					leaves = append(leaves, strings.Join(e.ErrorKind.KeywordPath(), "/"))
				}
				for _, c := range e.Causes {
					walk(c)
				}
			}
			walk(ve)
		} else if err != nil {
			t.Fatalf("%s: %v", tc.fixture, err)
		}
		switch {
		case tc.keyword == "" && len(leaves) != 0:
			t.Errorf("%s: positive control fails its branch: %v", tc.fixture, leaves)
		case tc.keyword != "" && (len(leaves) != 1 || leaves[0] != tc.keyword):
			t.Errorf("%s: want exactly one %q leaf in the %s branch, got %v", tc.fixture, tc.keyword, docType, leaves)
		}
	}
}
