package agent

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// coverageFactRef matches the fact reference an agent writes in a coverage
// entry's evidence ("fact 12", "fact#12", "fact_id=12", "fact id 12"). The word
// boundary keeps "artifact" out.
var coverageFactRef = regexp.MustCompile(`(?i)\bfact(?:[\s_]*id)?[\s_#:=-]*([0-9]+)`)

// cleanClaimBacking reports why a no_issue_found coverage entry's evidence
// cannot carry a clean claim, or "" when it can.
//
// prove_goal already refuses to close a goal on a fact that is not observed and
// provenance-verified. A coverage entry closes a frontier cell the same way —
// db.FrontierStateForOutcome turns no_issue_found with any non-empty evidence
// into verified_clean — so it needs the same standard. Otherwise an inferred
// claim, a paraphrase that never matched a tool result, or free text is enough
// to read a surface as clean and to shrink the uncovered frontier to zero.
//
// The check never blocks the write: record_coverage stores the entry as
// needs_follow_up instead, which leaves the cell untested and surfaces the gap
// to the planner. An entry carrying a complete discovery_artifact is exempt —
// that artifact is structured evidence of what was run.
func (t *ToolSet) cleanClaimBacking(evidence string) string {
	matches := coverageFactRef.FindAllStringSubmatch(evidence, -1)
	if len(matches) == 0 {
		return "evidence cites no fact id, so the clean claim cannot be checked against an observed, provenance-verified fact"
	}
	if t.ts == nil {
		return "fact verification is unavailable in this context"
	}
	seen := make(map[int64]bool, len(matches))
	var firstReason string
	for _, m := range matches {
		id, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || id <= 0 {
			if firstReason == "" {
				firstReason = fmt.Sprintf("evidence cites an unusable fact id %q", m[1])
			}
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		node, err := t.ts.GetNode(id)
		if err != nil || node == nil || node.Kind != db.KindFact {
			if firstReason == "" {
				firstReason = fmt.Sprintf("evidence cites fact %d, which is not a fact node of this task", id)
			}
			continue
		}
		reason := t.observedFactFailure(node, id)
		if reason == "" {
			return ""
		}
		if firstReason == "" {
			firstReason = reason
		}
	}
	if firstReason == "" {
		return "evidence cites no usable fact id"
	}
	return firstReason
}

// observedFactFailure mirrors the prove_goal fact gate (#124, F5, #602) and
// returns the first reason the fact cannot carry a claim, or "" when it can:
// verified provenance, observed confidence, an authoritative source, a matching
// recorded activity of this task, and evidence lines that are verbatim in the
// tool result they are tied to.
func (t *ToolSet) observedFactFailure(node *db.Node, id int64) string {
	if cp, isCap := isCapabilityNode(node); isCap {
		if !cp.Verified {
			return fmt.Sprintf("fact %d is an unverified capability (it needs a proving finding, fact or traffic reference)", id)
		}
		return ""
	}
	var fp map[string]any
	_ = json.Unmarshal(node.Payload, &fp)
	provRaw := payloadString(fp["provenance"])
	prov := strings.ToLower(strings.TrimSpace(provRaw))
	switch prov {
	case factProvenanceOperator, factProvenanceRecorded:
	default:
		note := payloadString(fp["provenance_note"])
		if note == "" {
			note = "its evidence is not tied to a recorded activity"
		}
		return fmt.Sprintf("fact %d has unverified provenance %q (%s)", id, provRaw, note)
	}
	confidence := payloadString(fp["confidence"])
	if strings.ToLower(strings.TrimSpace(confidence)) != "observed" {
		if confidence == "" {
			confidence = "none"
		}
		return fmt.Sprintf("fact %d has confidence %q, and only an observed fact can carry a clean claim", id, confidence)
	}
	sourceRaw := payloadString(fp["source"])
	source := strings.ToLower(strings.TrimSpace(sourceRaw))
	if source == factSourceTargetResponse {
		return fmt.Sprintf("fact %d has source \"target_response\", whose content the target could have planted", id)
	}
	var wantOperator bool
	switch {
	case source == factSourceOperatorInput && prov == factProvenanceOperator:
		wantOperator = true
	case source == factSourceToolOutput && prov == factProvenanceRecorded:
		wantOperator = false
	default:
		return fmt.Sprintf("fact %d source %q with provenance %q cannot carry a clean claim", id, sourceRaw, provRaw)
	}
	var actID int64
	if raw, ok := fp["provenance_activity_id"].(float64); ok && raw > 0 {
		actID = int64(raw)
	}
	okAct, err := t.ts.ActivityMatchesProvenance(actID, wantOperator)
	if err != nil {
		return fmt.Sprintf("fact %d activity verification unavailable (%v)", id, err)
	}
	if !okAct {
		return fmt.Sprintf("fact %d is not backed by a matching recorded activity in this task", id)
	}
	if !wantOperator {
		quoted, fits := factQuotedLines(payloadString(fp["evidence"]))
		holds, err := t.ts.ToolResultContainsQuotedLines(actID, quoted)
		if err != nil {
			return fmt.Sprintf("fact %d evidence verification unavailable (%v)", id, err)
		}
		if !fits || len(quoted) == 0 || !holds {
			return fmt.Sprintf("a line of fact %d's evidence is not in the tool result it is tied to", id)
		}
	}
	if source == factSourceOperatorInput {
		summary := normalizeOperatorMatchText(payloadString(fp["summary"]))
		evidence := normalizeOperatorMatchText(payloadString(fp["evidence"]))
		if summary == "" || evidence == "" || !strings.Contains(evidence, summary) {
			return fmt.Sprintf("operator_input fact %d summary is not contained in its verified operator evidence quote", id)
		}
	}
	return ""
}

func payloadString(v any) string {
	s, _ := v.(string)
	return s
}
