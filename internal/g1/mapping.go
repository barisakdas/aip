package g1

import (
	"fmt"

	"github.com/barisakdas/aip/internal/authority"
	"github.com/barisakdas/aip/internal/govern"
)

// The accessors read schema-validated JSON-model instances; a missing optional member gives the zero
// value. Integers are int64 from both the strict JSON parser and internal/structural.

func str(m map[string]any, k string) string { v, _ := m[k].(string); return v }

func boolean(m map[string]any, k string) bool { v, _ := m[k].(bool); return v }

func i64(m map[string]any, k string) int64 { v, _ := m[k].(int64); return v }

func obj(m map[string]any, k string) map[string]any { v, _ := m[k].(map[string]any); return v }

func strs(m map[string]any, k string) []string {
	list, _ := m[k].([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func objs(m map[string]any, k string) []map[string]any {
	list, _ := m[k].([]any)
	out := make([]map[string]any, 0, len(list))
	for _, x := range list {
		if o, ok := x.(map[string]any); ok {
			out = append(out, o)
		}
	}
	return out
}

func tierMode(m map[string]any) govern.PerTierMode {
	return govern.PerTierMode{Low: str(m, "low"), Medium: str(m, "medium"), High: str(m, "high")}
}

func tierInt(m map[string]any) govern.PerTierInt {
	return govern.PerTierInt{Low: int(i64(m, "low")), Medium: int(i64(m, "medium")), High: int(i64(m, "high"))}
}

func tierList(m map[string]any) govern.PerTierList {
	return govern.PerTierList{Low: strs(m, "low"), Medium: strs(m, "medium"), High: strs(m, "high")}
}

// mapPolicy maps a valid g1-policy-1 instance; ref names the document in findings. Approver keys go to
// the authority verifier only; a key that is not canonical base64 of 32 bytes makes the trusted policy
// invalid (fail closed).
func (l *loader) mapPolicy(ref string, m map[string]any) (*govern.Policy, []authority.Approver) {
	p := &govern.Policy{
		SchemaVersion: str(m, "schemaVersion"), PolicyID: str(m, "policyId"), Revision: i64(m, "revision"),
		ProtectedPaths: strs(m, "protectedPaths"), ApprovalMaxAgeDays: int(i64(m, "approvalMaxAgeDays")),
	}
	for _, x := range objs(m, "personas") {
		p.Personas = append(p.Personas, govern.Persona{
			ID: str(x, "id"), Title: str(x, "title"), Purpose: str(x, "purpose"), Fills: strs(x, "fills"),
			Sources: strs(x, "sources"), Tools: strs(x, "tools"), EscalatesTo: str(x, "escalatesTo"),
		})
	}
	for _, x := range objs(m, "sources") {
		p.Sources = append(p.Sources, govern.Source{
			ID: str(x, "id"), System: str(x, "system"), Transport: str(x, "transport"), Access: str(x, "access"),
			AuthorityClass: str(x, "authorityClass"), MandatoryFor: strs(x, "mandatoryFor"),
		})
	}
	for _, x := range objs(m, "checks") {
		p.Checks = append(p.Checks, govern.Check{ID: str(x, "id")})
	}
	for _, x := range objs(m, "stages") {
		g := obj(x, "gate")
		p.Stages = append(p.Stages, govern.Stage{
			ID: str(x, "id"), Persona: str(x, "persona"), DependsOn: strs(x, "dependsOn"), Subject: str(x, "subject"),
			Reviews: strs(x, "reviews"), RequiredChecks: tierList(obj(x, "requiredChecks")),
			Gate: govern.Gate{ID: str(g, "id"), Mode: tierMode(obj(g, "mode")), ApproverRoles: strs(g, "approverRoles"),
				MinApprovals: tierInt(obj(g, "minApprovals"))},
		})
	}
	if fg := obj(m, "finalGate"); fg != nil {
		p.FinalGate = &govern.FinalGate{ID: str(fg, "id"), ApproverRoles: strs(fg, "approverRoles"), MinApprovals: tierInt(obj(fg, "minApprovals"))}
	}
	r := obj(m, "risk")
	p.Risk = govern.RiskPolicy{Default: govern.Tier(str(r, "default")), OverrideRoles: strs(r, "overrideRoles"),
		PolicyOwnerRoles: strs(r, "policyOwnerRoles")}
	for _, x := range objs(r, "rules") {
		p.Risk.Rules = append(p.Risk.Rules, govern.RiskRule{ID: str(x, "id"), Tier: govern.Tier(str(x, "tier")), Paths: strs(x, "paths")})
	}
	var approvers []authority.Approver
	for i, x := range objs(m, "approvers") {
		a := authority.Approver{ID: str(x, "id"), Roles: strs(x, "roles"), PlatformIDs: strs(x, "platformIds")}
		var keyStrings []string // canonical base64 (ParsePublicKey refuses anything else), for floor 8
		for j, k := range objs(x, "keys") {
			pub, err := authority.ParsePublicKey(str(k, "publicKey"))
			if err != nil {
				l.add(CodePolicyKeyInvalid, ref, fmt.Sprintf("/approvers/%d/keys/%d/publicKey", i, j))
				continue
			}
			a.Keys = append(a.Keys, authority.Key{ID: str(k, "keyId"), Public: pub})
			keyStrings = append(keyStrings, str(k, "publicKey"))
		}
		approvers = append(approvers, a)
		p.Approvers = append(p.Approvers, govern.Approver{ID: a.ID, Roles: a.Roles, PlatformIDs: a.PlatformIDs, PublicKeys: keyStrings})
	}
	for _, x := range objs(m, "adapters") {
		p.Adapters = append(p.Adapters, govern.Adapter{Path: str(x, "path")})
	}
	if lc := obj(m, "lifecycle"); lc != nil {
		p.Lifecycle = govern.Lifecycle{MaxReturns: int(i64(lc, "maxReturns")), ClaimTTLHours: int(i64(lc, "claimTtlHours")),
			Sequencing: str(lc, "sequencing")}
	}
	return p, approvers
}

func actor(m map[string]any) govern.Actor {
	return govern.Actor{Kind: str(m, "kind"), ID: str(m, "id"), Tool: str(m, "tool")}
}

// mapEvent maps one g1-change-1 event (or the event fields of a g1-event-request-1).
func mapEvent(x map[string]any) govern.Event {
	ev := govern.Event{Seq: i64(x, "seq"), Type: str(x, "type"), Stage: str(x, "stage"), Actor: actor(obj(x, "actor")), At: str(x, "at"),
		Target: str(x, "target"), Reason: str(x, "reason"), DeliverableSHA256: str(x, "deliverableSha256"), Prev: str(x, "prev")}
	if to := obj(x, "to"); to != nil {
		a := actor(to)
		ev.To = &a
	}
	return ev
}

func mapChange(m map[string]any) *govern.Change {
	ref := obj(m, "policy")
	c := &govern.Change{
		SchemaVersion: str(m, "schemaVersion"), ChangeID: str(m, "changeId"), Title: str(m, "title"),
		Requester:    actor(obj(m, "requester")),
		Policy:       govern.PolicyRef{PolicyID: str(ref, "policyId"), Revision: i64(ref, "revision"), SHA256: str(ref, "sha256")},
		DeclaredRisk: govern.Tier(str(m, "declaredRisk")),
	}
	if o := obj(m, "riskOverride"); o != nil {
		c.RiskOverride = &govern.RiskOverride{Tier: govern.Tier(str(o, "tier")), Reason: str(o, "reason")}
	}
	for _, x := range objs(m, "stages") {
		d := obj(x, "deliverable")
		st := govern.ChangeStage{
			Stage: str(x, "stage"), Producer: actor(obj(x, "producer")),
			Deliverable: govern.Deliverable{Path: str(d, "path"), SHA256: str(d, "sha256")},
			Escalate:    boolean(x, "escalate"), CreatedAt: str(x, "createdAt"),
		}
		for _, s := range objs(x, "sources") {
			st.Sources = append(st.Sources, govern.SourceCitation{SourceID: str(s, "sourceId"), Version: str(s, "version"), SHA256: str(s, "sha256")})
		}
		c.Stages = append(c.Stages, st)
	}
	for _, x := range objs(m, "decisions") {
		d := govern.Decision{ID: str(x, "id"), Kind: str(x, "kind"), Stage: str(x, "stage"), Text: str(x, "text"),
			Status: str(x, "status"), Resolution: str(x, "resolution")}
		if r := obj(x, "resolvedBy"); r != nil {
			a := actor(r)
			d.ResolvedBy = &a
		}
		c.Decisions = append(c.Decisions, d)
	}
	for _, x := range objs(m, "events") {
		c.Events = append(c.Events, mapEvent(x))
	}
	return c
}

func mapSubject(m map[string]any) *govern.Subject {
	s := &govern.Subject{
		SchemaVersion: str(m, "schemaVersion"), BaseCommit: str(m, "baseCommit"), HeadCommit: str(m, "headCommit"),
		HeadTree: str(m, "headTree"), ContentTree: str(m, "contentTree"), Dirty: boolean(m, "dirty"),
		Actors: strs(m, "actors"),
	}
	s.ChangedPaths = changedPaths(m)
	for _, x := range objs(m, "commits") {
		s.Commits = append(s.Commits, govern.Commit{Commit: str(x, "commit"), ChangedPaths: changedPaths(x)})
	}
	return s
}

func changedPaths(m map[string]any) []govern.ChangedPath {
	var out []govern.ChangedPath
	for _, x := range objs(m, "changedPaths") {
		out = append(out, govern.ChangedPath{Status: str(x, "status"), Path: str(x, "path")})
	}
	return out
}

func mapChecks(m map[string]any) *govern.Checks {
	c := &govern.Checks{SchemaVersion: str(m, "schemaVersion"), HeadTree: str(m, "headTree")}
	for _, x := range objs(m, "results") {
		c.Results = append(c.Results, govern.CheckResult{CheckID: str(x, "checkId"), Outcome: str(x, "outcome")})
	}
	return c
}
