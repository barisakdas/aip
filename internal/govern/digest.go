package govern

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
)

func hexSum(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// subjectDigest frames a gate subject exactly as §3 states: "AIP-G1-SUBJECT\n", changeId "\n", gateId "\n",
// then every bound item as key "\t" value "\n", sorted by key (byte order). Result is lowercase hex.
func subjectDigest(changeID, gateID string, items map[string]string) string {
	keys := make([]string, 0, len(items))
	for k := range items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("AIP-G1-SUBJECT\n")
	b.WriteString(changeID + "\n")
	b.WriteString(gateID + "\n")
	for _, k := range keys {
		b.WriteString(k + "\t" + items[k] + "\n")
	}
	return hexSum(b.String())
}

// decisionsDigest frames the decision log (§3): "AIP-G1-DECISIONS\n", then per decision sorted by id
// id, kind, stage, status, sha256(text), sha256(resolution) joined by "\t" and ended by "\n".
func decisionsDigest(ds []Decision) string {
	sorted := append([]Decision(nil), ds...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	var b strings.Builder
	b.WriteString("AIP-G1-DECISIONS\n")
	for _, d := range sorted {
		b.WriteString(strings.Join([]string{d.ID, d.Kind, d.Stage, d.Status, hexSum(d.Text), hexSum(d.Resolution)}, "\t"))
		b.WriteString("\n")
	}
	return hexSum(b.String())
}

func (e *evaluator) treeItems(items map[string]string) {
	items["base"] = e.in.Subject.BaseCommit
	// The content tree, not headCommit or headTree: committing an approval changes those (G1 §3).
	items["tree"] = e.in.Subject.ContentTree
}

// deliverableItems binds the actual digest of each listed stage's deliverable. A stage without an entry or
// without its file cannot be bound; those are returned as findings and the subject is not computed.
func (e *evaluator) deliverableItems(gateID string, stages []string, items map[string]string) []Finding {
	var miss []Finding
	for _, s := range stages {
		if e.entry[s] == nil {
			miss = append(miss, Finding{Code: CodeStgMissing, GateID: gateID, Stage: s})
			continue
		}
		fs, ok := e.in.Deliverables[s]
		if !ok || !fs.Exists {
			miss = append(miss, Finding{Code: CodeStgDeliverableMissing, GateID: gateID, Stage: s})
			continue
		}
		items["deliverable:"+s] = fs.SHA256
	}
	return miss
}

// stageDigests computes the subject of every stage gate evaluated in this phase.
func (e *evaluator) stageDigests() {
	for _, id := range e.order {
		if !e.inPhase(id) {
			continue
		}
		g := e.stage[id].Gate.ID
		items := map[string]string{}
		miss := e.deliverableItems(g, e.closure[id], items)
		if e.stage[id].Subject == SubjectTree {
			e.treeItems(items)
		}
		// The decisions naming this stage are bound by its gate (§3), so a human approval of the gate
		// is what makes an answer or a resolution binding; the status fields alone are author claims.
		var own []Decision
		for _, d := range e.c.Decisions {
			if d.Stage == id {
				own = append(own, d)
			}
		}
		if len(own) > 0 {
			items["decisions:"+id] = decisionsDigest(own)
		}
		// The lifecycle history of the stage (§2.7, §3): an approval also fixes the history it approved, and
		// a return or a resubmission makes it stale.
		items["events:"+id] = e.eventsDigest(id)
		if len(miss) > 0 {
			e.bindFindings = append(e.bindFindings, miss...)
			continue
		}
		e.digests[g] = subjectDigest(e.c.ChangeID, g, items)
	}
}

// overrideDigest computes the risk-override subject (merge phase, override present).
func (e *evaluator) overrideDigest() {
	o := e.c.RiskOverride
	if e.in.Phase != PhaseMerge || o == nil {
		return
	}
	items := map[string]string{"tier": string(o.Tier), "reason-sha256": hexSum(o.Reason)}
	e.treeItems(items)
	e.digests[RiskOverrideGate] = subjectDigest(e.c.ChangeID, RiskOverrideGate, items)
}

// finalDigest computes the final gate subject; it needs the effective tier.
func (e *evaluator) finalDigest() {
	if e.in.Phase != PhaseMerge {
		return
	}
	g := e.p.FinalGate.ID
	items := map[string]string{
		"decisions": decisionsDigest(e.c.Decisions),
		"risk":      string(e.tier),
		"policy":    e.in.PolicyDigest,
	}
	// Every parent layer (§2.6), so that a final approval is tied to the whole layer set.
	for i, lp := range e.in.Parents {
		items["layer:"+strconv.Itoa(i)] = lp.SHA256
	}
	e.treeItems(items)
	miss := e.deliverableItems(g, e.order, items)
	if len(miss) > 0 {
		e.bindFindings = append(e.bindFindings, miss...)
		return
	}
	e.digests[g] = subjectDigest(e.c.ChangeID, g, items)
}

// SubjectDigests returns gateId -> subjectDigest for every gate that can be approved in the input's phase:
// stage gates evaluated in that phase, and in merge phase the final gate and, when the change requests a
// risk override, "risk-override". A gate whose bound deliverables are missing is left out and reported.
// Input or floor findings stop the computation and are returned alone.
func SubjectDigests(in Input) (map[string]string, []Finding) {
	e, stop := prepare(in)
	if stop != nil {
		return map[string]string{}, stop
	}
	e.stageDigests()
	e.overrideDigest()
	e.computeRisk()
	e.finalDigest()
	out := make(map[string]string, len(e.digests))
	for k, v := range e.digests {
		out[k] = v
	}
	return out, normalize(e.bindFindings)
}
