// The G1 preview suite exercises a verifier through the public CLI.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

// An expected finding matches an actual one when every non-empty expected field is equal. A code
// ending in "*" matches every code with that prefix (the specification names some codes only by
// family, for example POL-FLOOR-*).
type finding struct {
	Code   string `json:"code"`
	GateID string `json:"gateId"`
	Stage  string `json:"stage"`
	Detail string `json:"detail"`
	Ref    string `json:"ref"`
	Path   string `json:"path"`
}

type gate struct {
	GateID  string `json:"gateId"`
	Mode    string `json:"mode"`
	Status  string `json:"status"`
	Returns *int   `json:"returns"`
}

// Codes, Tier and Gates are optional expectations added after the first 17 cases: the exact sorted
// list of blocking codes, the effective risk tier and per-gate mode, status and returns count.
type vector struct {
	Name     string             `json:"name"`
	Files    map[string]*string `json:"files"`
	Exit     int                `json:"exit"`
	Result   string             `json:"result"`
	Findings []finding          `json:"findings"`
	Notices  []finding          `json:"notices"`
	Subjects map[string]string  `json:"subjects"`
	Codes    *[]string          `json:"codes"`
	Tier     string             `json:"tier"`
	Gates    []gate             `json:"gates"`
	Status   *statusExpect      `json:"status"`
	Event    *eventExpect       `json:"event"`
}

// statusExpect is checked against `aip --json gate status request.json`: exit status, data.valid
// and, per listed stage, state and order (§8). Status envelopes are not part of strict mode.
type statusExpect struct {
	Exit   int           `json:"exit"`
	Valid  bool          `json:"valid"`
	Stages []stageStatus `json:"stages"`
}

type stageStatus struct {
	Stage string `json:"stage"`
	State string `json:"state"`
	Order string `json:"order"`
}

// eventExpect is checked against `aip --json gate event <request>`: exit status, data.legal and
// the expected findings (subset, as for gate check).
type eventExpect struct {
	Request  string    `json:"request"`
	Exit     int       `json:"exit"`
	Legal    bool      `json:"legal"`
	Findings []finding `json:"findings"`
}

type suite struct {
	Contract string             `json:"cliContract"`
	Base     map[string]*string `json:"base"`
	Cases    []vector           `json:"cases"`
}

type expected map[string]map[string]json.RawMessage

type gateResult struct {
	ID      string `json:"gateId"`
	Digest  string `json:"subjectDigest"`
	Mode    string `json:"mode"`
	Status  string `json:"status"`
	Returns int    `json:"returns"`
}

type response struct {
	raw      []byte
	Contract string `json:"cliContract"`
	Data     struct {
		Result   string    `json:"result"`
		Codes    []string  `json:"codes"`
		Findings []finding `json:"findings"`
		Notices  []finding `json:"notices"`
		Risk     *struct {
			Tier string `json:"tier"`
		} `json:"risk"`
		Gates []gateResult `json:"gates"`
	} `json:"data"`
}

func main() {
	verifier := flag.String("aip", "", "path to the verifier executable")
	repo := flag.String("repo", ".", "source checkout containing the published vectors")
	strict := flag.Bool("strict", false, "also compare every complete result envelope against strict-results.json")
	record := flag.Bool("record", false, "add the envelopes of passing cases that strict-results.json lacks (regression data, never expectations)")
	flag.Parse()
	if *verifier == "" || flag.NArg() != 0 || (*strict && *record) {
		flag.Usage()
		os.Exit(2)
	}
	bin, err := filepath.Abs(*verifier)
	if err == nil {
		err = run(bin, *repo, *strict, *record)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(bin, repo string, strict, record bool) error {
	bundle := os.DirFS(filepath.Join(repo, "protocol/governance/g1/vectors"))
	data, err := fs.ReadFile(bundle, "suite.json")
	if err != nil {
		return err
	}
	var s suite
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if len(s.Cases) == 0 || s.Contract == "" {
		return errors.New("empty vector suite or contract token")
	}
	walkthrough := os.DirFS(filepath.Join(repo, "examples/g1-walkthrough"))
	var exact expected
	var rawStrict []byte
	if strict || record {
		rawStrict, err = fs.ReadFile(bundle, "strict-results.json")
		if err != nil {
			return err
		}
		if err := json.Unmarshal(rawStrict, &exact); err != nil {
			return err
		}
		if strict && len(exact) != len(s.Cases) {
			return errors.New("strict case count differs")
		}
	}
	var failures []error
	var recorded []string
	for _, v := range s.Cases {
		if strict {
			count := 1
			if len(v.Subjects) != 0 {
				count++
			}
			if len(exact[v.Name]) != count {
				return fmt.Errorf("unexpected strict envelope count for %s", v.Name)
			}
		}
		var want map[string]json.RawMessage
		if strict {
			want = exact[v.Name]
		}
		got := map[string]json.RawMessage{}
		if err := runCase(bin, walkthrough, bundle, s, v, want, got); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", v.Name, err))
			continue
		}
		fmt.Printf("PASS %s\n", v.Name)
		if _, known := exact[v.Name]; record && !known {
			line, err := envelopeLine(v.Name, got)
			if err != nil {
				return err
			}
			recorded = append(recorded, line)
		}
	}
	fmt.Printf("%d/%d G1 vectors passed\n", len(s.Cases)-len(failures), len(s.Cases))
	if len(recorded) > 0 {
		// New entries go right after the opening brace, so every existing line stays byte-identical.
		rest, ok := bytes.CutPrefix(rawStrict, []byte("{\n"))
		if !ok {
			return errors.New("strict-results.json does not start with an opening brace line")
		}
		out := append([]byte("{\n"+strings.Join(recorded, "")), rest...)
		path := filepath.Join(repo, "protocol/governance/g1/vectors/strict-results.json")
		if err := os.WriteFile(path, out, 0o644); err != nil {
			return err
		}
		fmt.Printf("recorded %d strict envelopes\n", len(recorded))
	}
	return errors.Join(failures...)
}

// envelopeLine renders one strict-results.json entry in the file's own layout: two spaces, the
// quoted name, the captured envelopes as compact JSON in CLI key order, and a comma.
func envelopeLine(name string, got map[string]json.RawMessage) (string, error) {
	key, err := json.Marshal(name)
	if err != nil {
		return "", err
	}
	var parts []string
	for _, verb := range []string{"check", "subject"} {
		raw, ok := got[verb]
		if !ok {
			continue
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, raw); err != nil {
			return "", err
		}
		parts = append(parts, `"`+verb+`":`+compact.String())
	}
	return "  " + string(key) + ": {" + strings.Join(parts, ",") + "},\n", nil
}

func runCase(bin string, walkthrough, bundle fs.FS, s suite, v vector, want, got map[string]json.RawMessage) error {
	dir, err := os.MkdirTemp("", "aip-g1-vector-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	files := make(map[string]*string, len(s.Base)+len(v.Files))
	err = fs.WalkDir(walkthrough, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("walkthrough path %q is not a regular file", path)
		}
		b, err := fs.ReadFile(walkthrough, path)
		if err != nil {
			return err
		}
		text := string(b)
		files[path] = &text
		return nil
	})
	if err != nil {
		return err
	}
	sources := maps.Clone(s.Base)
	maps.Copy(sources, v.Files)
	for path, source := range sources {
		if source == nil {
			delete(files, path)
			continue
		}
		if !fs.ValidPath(*source) || !strings.HasPrefix(*source, "fixtures/") {
			return fmt.Errorf("invalid vector source %q", *source)
		}
		data, err := fs.ReadFile(bundle, *source)
		if err != nil {
			return err
		}
		text := string(data)
		files[path] = &text
	}
	for path, body := range files {
		if body == nil {
			continue
		}
		if !filepath.IsLocal(filepath.FromSlash(path)) || strings.ContainsAny(path, "\\:") {
			return fmt.Errorf("invalid fixture path %q", path)
		}
		target := filepath.Join(dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(target, []byte(*body), 0o600); err != nil {
			return err
		}
	}
	result, exit, err := invoke(bin, dir, "check")
	if err != nil {
		return err
	}
	got["check"] = result.raw
	if want != nil && !sameEnvelope(result.raw, want["check"]) {
		return errors.New("strict gate check envelope differs")
	}
	if exit != v.Exit || result.Contract != s.Contract || result.Data.Result != v.Result {
		return fmt.Errorf("got exit %d, contract %q, result %q; want %d, %q, %q (findings %v, notices %v)",
			exit, result.Contract, result.Data.Result, v.Exit, s.Contract, v.Result, result.Data.Findings, result.Data.Notices)
	}
	if v.Result == "pass" && len(result.Data.Findings) != 0 {
		return fmt.Errorf("unexpected findings on pass: %v", result.Data.Findings)
	}
	if err := checkFindings("finding", result.Data.Findings, v.Findings); err != nil {
		return err
	}
	if err := checkFindings("notice", result.Data.Notices, v.Notices); err != nil {
		return err
	}
	if v.Codes != nil && !slices.Equal(result.Data.Codes, *v.Codes) && (len(*v.Codes) != 0 || len(result.Data.Codes) != 0) {
		return fmt.Errorf("codes %v, want exactly %v", result.Data.Codes, *v.Codes)
	}
	if v.Tier != "" && (result.Data.Risk == nil || result.Data.Risk.Tier != v.Tier) {
		return fmt.Errorf("risk %+v, want tier %q", result.Data.Risk, v.Tier)
	}
	for _, want := range v.Gates {
		i := slices.IndexFunc(result.Data.Gates, func(g gateResult) bool { return g.ID == want.GateID })
		if i < 0 {
			return fmt.Errorf("missing gate %s", want.GateID)
		}
		got := result.Data.Gates[i]
		if (want.Mode != "" && got.Mode != want.Mode) || (want.Status != "" && got.Status != want.Status) ||
			(want.Returns != nil && got.Returns != *want.Returns) {
			return fmt.Errorf("gate %s got mode %q status %q returns %d, want %+v", want.GateID, got.Mode, got.Status, got.Returns, want)
		}
	}
	if v.Status != nil {
		if err := checkStatus(bin, dir, s.Contract, *v.Status); err != nil {
			return err
		}
	}
	if v.Event != nil {
		if err := checkEvent(bin, dir, s.Contract, *v.Event); err != nil {
			return err
		}
	}
	if len(v.Subjects) > 0 {
		subject, exit, err := invoke(bin, dir, "subject")
		if err != nil {
			return err
		}
		got["subject"] = subject.raw
		if want != nil && !sameEnvelope(subject.raw, want["subject"]) {
			return errors.New("strict gate subject envelope differs")
		}
		actual := make(map[string]string, len(subject.Data.Gates))
		for _, gate := range subject.Data.Gates {
			actual[gate.ID] = gate.Digest
		}
		for id, digest := range v.Subjects {
			if exit != 0 || subject.Contract != s.Contract || actual[id] != digest {
				return fmt.Errorf("subject %s got %q, want %q (exit %d)", id, actual[id], digest, exit)
			}
		}
	}
	return nil
}

func checkStatus(bin, dir, contract string, want statusExpect) error {
	raw, exit, err := run1(bin, dir, "status", "request.json")
	if err != nil {
		return err
	}
	var got struct {
		Contract string `json:"cliContract"`
		Data     struct {
			Valid  bool          `json:"valid"`
			Stages []stageStatus `json:"stages"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		return err
	}
	if exit != want.Exit || got.Contract != contract || got.Data.Valid != want.Valid {
		return fmt.Errorf("gate status got exit %d valid %v; want %d %v", exit, got.Data.Valid, want.Exit, want.Valid)
	}
	for _, w := range want.Stages {
		i := slices.IndexFunc(got.Data.Stages, func(s stageStatus) bool { return s.Stage == w.Stage })
		if i < 0 || (w.State != "" && got.Data.Stages[i].State != w.State) || (w.Order != "" && got.Data.Stages[i].Order != w.Order) {
			return fmt.Errorf("gate status stage %+v, got %+v", w, got.Data.Stages)
		}
	}
	return nil
}

func checkEvent(bin, dir, contract string, want eventExpect) error {
	if !filepath.IsLocal(filepath.FromSlash(want.Request)) {
		return fmt.Errorf("invalid event request path %q", want.Request)
	}
	raw, exit, err := run1(bin, dir, "event", want.Request)
	if err != nil {
		return err
	}
	var got struct {
		Contract string `json:"cliContract"`
		Data     struct {
			Legal    bool      `json:"legal"`
			Findings []finding `json:"findings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		return err
	}
	if exit != want.Exit || got.Contract != contract || got.Data.Legal != want.Legal {
		return fmt.Errorf("gate event got exit %d legal %v findings %+v; want %d %v", exit, got.Data.Legal, got.Data.Findings, want.Exit, want.Legal)
	}
	return checkFindings("event finding", got.Data.Findings, want.Findings)
}

func invoke(bin, dir, verb string) (response, int, error) {
	output, exit, err := run1(bin, dir, verb, "request.json")
	var r response
	if err != nil {
		return r, 0, err
	}
	r.raw = output
	return r, exit, json.Unmarshal(output, &r)
}

// run1 runs `aip --json gate <verb> <file>` in dir and returns stdout and the exit status.
func run1(bin, dir, verb, file string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--json", "gate", verb, file)
	cmd.Dir = dir
	cmd.Stderr = io.Discard
	output, err := cmd.Output()
	exit := 0
	if err != nil {
		var process *exec.ExitError
		switch {
		case ctx.Err() != nil:
			return nil, 0, ctx.Err()
		case errors.As(err, &process):
			exit = process.ExitCode()
		default:
			return nil, 0, err
		}
	}
	return output, exit, nil
}

// Object key order and whitespace are immaterial. Preserve every array
// position, field, null and numeric literal, including dependent findings.
func sameEnvelope(actual, expected []byte) bool {
	var a, b map[string]any
	for _, item := range []struct {
		data []byte
		dest *map[string]any
	}{{actual, &a}, {expected, &b}} {
		d := json.NewDecoder(bytes.NewReader(item.data))
		d.UseNumber()
		if d.Decode(item.dest) != nil || *item.dest == nil || d.Decode(new(any)) != io.EOF {
			return false
		}
	}
	return reflect.DeepEqual(a, b)
}

func checkFindings(label string, actual, expected []finding) error {
	for _, want := range expected {
		if !slices.ContainsFunc(actual, func(got finding) bool {
			return sameCode(got.Code, want.Code) && (want.GateID == "" || got.GateID == want.GateID) &&
				(want.Stage == "" || got.Stage == want.Stage) && (want.Detail == "" || got.Detail == want.Detail) &&
				(want.Ref == "" || got.Ref == want.Ref) && (want.Path == "" || got.Path == want.Path)
		}) {
			return fmt.Errorf("missing %s %+v (got %+v)", label, want, actual)
		}
	}
	return nil
}

func sameCode(got, want string) bool {
	if prefix, ok := strings.CutSuffix(want, "*"); ok {
		return strings.HasPrefix(got, prefix)
	}
	return got == want
}
