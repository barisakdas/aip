// Package resumecheck composes schema validation and resume rule evaluation.
// It checks supplied snapshots only; it neither authenticates state nor resumes work.
package resumecheck

import (
	"embed"
	"encoding/json"
	"io/fs"
	"math/big"
	"regexp"
	"sort"
	"time"

	"github.com/barisakdas/aip/internal/structural"
)

//go:embed catalog/catalog.json catalog/schemas/*.json
var resources embed.FS

type checker struct{ catalog *structural.Catalog }

func newChecker() (*checker, error) {
	f, err := fs.Sub(resources, "catalog")
	if err != nil {
		return nil, err
	}
	c, err := structural.LoadOfflineCatalog(f)
	if err != nil {
		return nil, err
	}
	return &checker{catalog: c}, nil
}

func object(v any) map[string]any { m, _ := v.(map[string]any); return m }
func str(v any) string            { s, _ := v.(string); return s }
func isText(v any) bool           { _, ok := v.(string); return ok }

// check is the internal evaluation entry. Both artifacts must pass the
// embedded schemas before any semantic rule can return an accepting result.
func (c *checker) check(input map[string]any) ([]string, error) {
	cur := object(input["current"])
	if !validContext(cur) {
		return []string{"RES-CONTEXT-INVALID"}, nil
	}
	for _, a := range []struct {
		value        any
		family, code string
	}{
		{input["handoff"], "handoff", "RES-HANDOFF-SCHEMA-INVALID"},
		{cur["claim"], "claim", "RES-CLAIM-SCHEMA-INVALID"},
	} {
		out, err := c.catalog.Validate(object(a.value), a.family)
		if err != nil {
			return nil, err
		}
		if out.Result != "ok" {
			return []string{a.code}, nil
		}
	}
	return evaluate(object(input["handoff"]), cur), nil
}

func validContext(c map[string]any) bool {
	if c == nil {
		return false
	}
	for _, k := range []string{"storyId", "now", "headCommit", "storyState"} {
		if !isText(c[k]) {
			return false
		}
	}
	if _, ok := c["artifactsValid"].(bool); !ok {
		return false
	}
	n, ok := c["policyRevision"].(json.Number)
	if !ok {
		return false
	}
	if _, err := n.Int64(); err != nil {
		return false
	}
	if c["actor"] != nil {
		a := object(c["actor"])
		if a == nil {
			return false
		}
		for _, k := range []string{"kind", "id"} {
			if a[k] != nil && !isText(a[k]) {
				return false
			}
		}
	}
	return true
}

// samePolicyRevision compares two decoded policyRevision values by exact numeric
// value. Input is decoded with UseNumber, so both are json.Number literals. The
// comparison is rational, not float64, so 2^53 and 2^53+1 differ, while a
// schema-valid handoff literal such as "1.0" or "1e0" still equals "1" (JSON Schema
// treats them as the same integer). Anything that is not a json.Number or does not
// parse counts as a difference, so the caller reports RES-POLICY-CHANGED instead of
// staying silent. Magnitudes are bounded before this point: the handoff by its
// schema (1..2147483647) and the current value by validContext (int64).
func samePolicyRevision(handoff, current any) bool {
	h, ok := handoff.(json.Number)
	if !ok {
		return false
	}
	c, ok := current.(json.Number)
	if !ok {
		return false
	}
	hv, ok := new(big.Rat).SetString(string(h))
	if !ok {
		return false
	}
	cv, ok := new(big.Rat).SetString(string(c))
	if !ok {
		return false
	}
	return hv.Cmp(cv) == 0
}

var timestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)

func instant(v any) (time.Time, bool) {
	s := str(v)
	if !timestamp.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil && t.Year() >= 1
}

// evaluate consumes only schema-validated artifacts. It is intentionally private.
// The ordering and codes follow W1 run-6 resume/resume_claim; schema rejection is
// an earlier stage and therefore does not preserve semantic-only classifications.
func evaluate(ho, cur map[string]any) []string {
	cl := object(cur["claim"])
	now, ok := instant(cur["now"])
	if !ok {
		return []string{"RES-TIME-INVALID"}
	}
	created, ok := instant(ho["createdAt"])
	if !ok {
		return []string{"RES-TIME-INVALID"}
	}
	acquired, ok := instant(cl["acquiredAt"])
	if !ok {
		return []string{"RES-TIME-INVALID"}
	}
	rec := object(cl["recovery"])
	var recovered time.Time
	if rec != nil {
		recovered, ok = instant(rec["recoveredAt"])
		if !ok {
			return []string{"RES-TIME-INVALID"}
		}
	}
	codes := map[string]bool{}
	add := func(code string, when bool) {
		if when {
			codes[code] = true
		}
	}
	rev := object(ho["verifiedRevision"])
	if rev["commit"] == nil {
		add("RES-REVISION-UNVERIFIED", true)
	} else {
		add("RES-REVISION-CHANGED", rev["commit"] != cur["headCommit"])
	}
	add("RES-POLICY-CHANGED", !samePolicyRevision(ho["policyRevision"], cur["policyRevision"]))
	add("RES-STORY-MISMATCH", ho["storyId"] != cur["storyId"] || cl["storyId"] != ho["storyId"])
	add("RES-CLAIM-NOT-HELD", cl["status"] != "held" && cl["status"] != "recovered")
	actor, owner := object(cur["actor"]), object(cl["owner"])
	add("RES-ACTOR-NOT-OWNER", actor["kind"] != owner["kind"] || actor["id"] != owner["id"])
	add("RES-CLAIM-STALE", rec != nil && recovered.After(now))
	if rec != nil && rec["previousClaimId"] == cl["claimId"] {
		add("RES-CLAIM-MISMATCH", true)
	} else if ho["claimReference"] == cl["claimId"] {
		add("RES-CLAIM-STALE", acquired.After(created) || created.After(now))
	} else if cl["status"] == "recovered" && rec != nil && ho["claimReference"] == rec["previousClaimId"] {
		add("RES-CLAIM-STALE", created.After(recovered) || recovered.After(now) || acquired.After(now))
	} else {
		add("RES-CLAIM-MISMATCH", true)
	}
	add("RES-ARTIFACTS-INVALID", cur["artifactsValid"] == false)
	add("RES-STORY-NOT-ACTIVE", cur["storyState"] != "active" && cur["storyState"] != "blocked")
	out := make([]string, 0, len(codes))
	for code := range codes {
		out = append(out, code)
	}
	sort.Strings(out)
	return out
}
