package cli

import (
	"errors"
	"io"
	"os"
	"strings"

	"github.com/barisakdas/aip/internal/resumecheck"
	"github.com/barisakdas/aip/internal/structural"
)

// openRegular opens path only if it names a regular file, checked before opening
// (so a device or pipe is never opened) and again on the open handle, which must
// also be the same file that was checked (a path swapped in between is refused).
func (d *deps) openRegular(path string) (*os.File, bool) {
	before, err := os.Stat(path)
	if err != nil || !before.Mode().IsRegular() {
		return nil, false
	}
	pinIdentity(before)
	d.beforeOpen(path)
	f, err := os.OpenFile(path, os.O_RDONLY|openNonblock, 0)
	if err != nil {
		return nil, false
	}
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		f.Close()
		return nil, false
	}
	return f, true
}

// pinIdentity loads the file identity of a stat result now. On Windows os.Stat and os.Lstat
// read the volume and file index lazily, from the path, on the first os.SameFile call; without
// this, a path swapped before the open would be compared with itself and pass.
func pinIdentity(fi os.FileInfo) { os.SameFile(fi, fi) }

func rejected(result string, diagnostics ...finding) validateData {
	if diagnostics == nil {
		diagnostics = []finding{}
	}
	return validateData{Coverage: "structural-only", Result: result, Diagnostics: diagnostics}
}

// validateFile runs D07-R2 validate steps 1-3 on one explicit local file. An error return means
// exit 1 internal_error; every rejection is a result with exit 4.
func (d *deps) validateFile(path string) (validateData, error) {
	// Step 1: read at most MaxFile+1 bytes, so an oversized file reaches the D3 size check.
	f, ok := d.openRegular(path)
	if !ok {
		return rejected("input-unreadable"), nil
	}
	data, err := io.ReadAll(io.LimitReader(f, structural.MaxFile+1))
	f.Close()
	if err != nil {
		return rejected("input-unreadable"), nil
	}
	form, families := structural.FormYAML, []string{"project-config", "specification-reference", "required-check"}
	if strings.HasSuffix(path, ".md") {
		form, families = structural.FormMarkdown, []string{"story"}
	}
	return validateBytes(data, form, families, d.loadCatalog)
}

// validateBytes runs D07-R2 validate steps 2-3 on bytes already read: the structural load in the
// given form, then the catalog over the given families. Project validate (revision 3) uses the
// same steps with a family list fixed by the candidate's role.
func validateBytes(data []byte, form structural.Form, families []string, catalog func() (*structural.Catalog, error)) (validateData, error) {
	d, _, err := loadValidate(data, form, families, catalog)
	return d, err
}

// loadValidate is validateBytes that also returns the loaded instance (nil after a structural
// reject). Project validate with --references (revision 5 candidate) keeps the instances of valid
// files for the reference analysis; the result is exactly validateBytes's.
func loadValidate(data []byte, form structural.Form, families []string, catalog func() (*structural.Catalog, error)) (validateData, map[string]any, error) {
	instance, _, err := structural.LoadArtifact(data, form)
	if err != nil {
		var reject *structural.Reject
		if errors.As(err, &reject) {
			return rejected("structural-reject", finding{reject.Code, reject.Where}), nil, nil
		}
		return validateData{}, nil, err
	}
	d, err := validateInstance(instance, families, catalog)
	return d, instance, err
}

// validateInstance is D07-R2 step 3: the embedded Accepted S6 catalog; the first outcome that is
// not family-mismatch wins.
func validateInstance(instance map[string]any, families []string, catalog func() (*structural.Catalog, error)) (validateData, error) {
	cat, err := catalog()
	if err != nil {
		return validateData{}, err
	}
	for _, family := range families {
		out, err := cat.Validate(instance, family)
		if errors.Is(err, structural.ErrRegexTimeout) {
			return rejected("structural-reject", finding{"SCHEMA-REGEX-TIMEOUT", ""}), nil
		}
		if err != nil {
			return validateData{}, err
		}
		switch out.Result {
		case "family-mismatch":
			continue
		case "ok":
			r := rejected("valid")
			r.Family = &family
			return r, nil
		case "invalid":
			diagnostics := make([]finding, 0, len(out.Keywords))
			for _, k := range out.Keywords {
				diagnostics = append(diagnostics, finding{"SCHEMA-KEYWORD", k})
			}
			r := rejected("schema-invalid", diagnostics...)
			r.Family = &family
			return r, nil
		case "unsupported":
			return rejected("unsupported-version", finding{"SCHEMA-VERSION-UNSUPPORTED", "/schemaVersion"}), nil
		default:
			return validateData{}, errInternal
		}
	}
	return rejected("form-mismatch", finding{"FORM-FAMILY-MISMATCH", "/schemaVersion"}), nil
}

// resumeFile runs resume check on one explicit snapshot file with the resumecheck
// transport limits. It returns the sorted codes and exit 0, 1 or 4.
func (d *deps) resumeFile(path string) ([]string, int) {
	f, ok := d.openRegular(path)
	if !ok {
		return []string{resumecheck.CodeInputUnreadable}, resumecheck.ExitRejected
	}
	defer f.Close()
	return resumecheck.Check(f)
}
