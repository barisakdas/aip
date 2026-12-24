package g1

import (
	"fmt"

	"github.com/barisakdas/aip/internal/govern"
)

const codePolicyPinMismatch = "POLICY-PREFLIGHT-DIGEST-MISMATCH"

// PolicyFilePin is a local copy of policy bytes and their expected SHA-256.
// The host derives the proposed policy pin from the reviewed commit and the
// parent pins from its trusted configuration.
type PolicyFilePin struct {
	File   string
	SHA256 string
}

// PolicyPreflight describes a prospective policy. It carries no merge verdict
// or approval subject. The policy in force still governs the transition PR.
type PolicyPreflight struct {
	Result   string               `json:"result"`
	Layers   []govern.PolicyLayer `json:"policyLayers"`
	Findings []govern.Finding     `json:"findings"`
}

// CheckProposedPolicy checks an exact proposed policy and an ordered, nonempty
// set of already trusted parent pins for the layered hosted pilot.
func CheckProposedPolicy(policyPath string, proposed PolicyFilePin, parents []PolicyFilePin, fsys FS) (PolicyPreflight, error) {
	report := PolicyPreflight{Result: "blocked", Layers: []govern.PolicyLayer{}, Findings: []govern.Finding{}}
	l := &loader{fsys: fsys}
	if !confinedRel(policyPath) {
		l.add(CodePolicyPathInvalid, "policy", "")
	}
	if len(parents) == 0 || len(parents) > govern.MaxParentPolicies {
		l.add(govern.CodeInLayerInvalid, "parentPolicies", "")
	}
	if len(l.findings) > 0 {
		report.Findings = sortFindings(l.findings)
		return report, nil
	}

	policy, err := l.readPinnedPolicy("policy", proposed)
	if err != nil {
		return PolicyPreflight{}, err
	}
	input := govern.Input{Policy: policy, PolicyDigest: proposed.SHA256, PolicyPath: policyPath}
	for i, pin := range parents {
		parent, err := l.readPinnedPolicy(layerRef(i), pin)
		if err != nil {
			return PolicyPreflight{}, err
		}
		input.Parents = append(input.Parents, govern.ParentPolicy{Policy: parent, SHA256: pin.SHA256})
	}
	if len(l.findings) > 0 {
		report.Findings = sortFindings(l.findings)
		return report, nil
	}

	report.Layers = govern.Layers(input)
	report.Findings = append(report.Findings, govern.ValidatePolicy(policy, policyPath)...)
	if len(report.Findings) == 0 {
		for i, parent := range input.Parents {
			for _, finding := range govern.CheckLayers(parent.Policy, policy) {
				finding.Ref = fmt.Sprintf("layer:%d/%s", i, finding.Ref)
				report.Findings = append(report.Findings, finding)
			}
		}
	}
	report.Findings = sortFindings(report.Findings)
	if len(report.Findings) == 0 {
		report.Result = "valid"
	}
	return report, nil
}

func (l *loader) readPinnedPolicy(ref string, pin PolicyFilePin) (*govern.Policy, error) {
	data, doc, err := l.readDoc(ref, pin.File, "g1-policy-1", MaxDocument)
	if err != nil || doc == nil {
		return nil, err
	}
	if sha(data) != pin.SHA256 {
		l.add(codePolicyPinMismatch, ref, "")
		return nil, nil
	}
	policy, _ := l.mapPolicy(ref, doc)
	return policy, nil
}
