package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// recordCoverage writes one coverage-ledger entry (db/coverage_ledger.go). It is a
// coverage-only tool: dropped from the tool list when the task's coverage_enabled
// is false, and its handler refuses to write in that case. Missing evidence or
// reason is accepted and surfaced as a gap (warn, do not block).
func (t *ToolSet) recordCoverage() actool.CoreTool {
	return writeTool(
		"record_coverage",
		"Record what you examined on a surface for one risk class (use the goal's vulnclass as risk_area when it applies), including negative results, so an absent finding is never read as a clean target. A no_issue_found entry closes the surface as clean, so its evidence must cite a fact id whose confidence is observed and whose provenance is server-verified (or the entry must carry a complete discovery_artifact); an entry whose clean claim is not backed that way is still recorded, as needs_follow_up.",
		obj(map[string]any{
			"surface":            str("what was examined: a URL, endpoint, parameter, host or feature"),
			"risk_area":          str("risk class, e.g. sqli, xss, idor"),
			"actor":              str("optional identity, role, or auth state tested (e.g. anon, user_a, admin)"),
			"outcome":            map[string]any{"type": "string", "enum": []string{db.OutcomeReported, db.OutcomeNoIssueFound, db.OutcomeRuledOut, db.OutcomeNotApplicable, db.OutcomeNeedsFollowUp}, "description": "result for this surface and risk class"},
			"evidence":           str("required for no_issue_found: the id of the fact that shows the test, e.g. \"fact 42\"; that fact must be observed and provenance-verified, otherwise the entry is recorded as needs_follow_up"),
			"reason":             str("required for ruled_out and not_applicable: why"),
			"discovery_artifact": map[string]any{"type": "object", "description": "required when declaring a route space exhausted: {wordlist_run:{wordlist,entries_tested,discovered}, nested_paths:[...], parameters_tested:[...], method_matrix:[...], static_docs_js_reviewed:[...]}"},
		}, "surface", "risk_area", "outcome"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.coverageDisabled {
				return actool.Errorf("record_coverage is disabled: the coverage feature is off for this task"), nil
			}
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("record_coverage requires a task context"), nil
			}
			var raw struct {
				db.CoverageEntry
				DiscoveryArtifact *DiscoveryArtifact `json:"discovery_artifact"`
			}
			if err := json.Unmarshal(in, &raw); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			e := raw.CoverageEntry
			e.Outcome = strings.ToLower(strings.TrimSpace(e.Outcome))
			e.Worker, e.IntentID = t.worker, t.ownerNode
			exhaustClaim := isRouteDiscoveryRiskArea(e.RiskArea) && (e.Outcome == db.OutcomeNoIssueFound || e.Outcome == db.OutcomeRuledOut)
			if raw.DiscoveryArtifact != nil || exhaustClaim {
				if raw.DiscoveryArtifact == nil {
					return actool.Errorf(missingDiscoveryCoverageError(nil).Error()), nil
				}
				if missing := raw.DiscoveryArtifact.MissingChecks(); len(missing) > 0 {
					return actool.Errorf("discovery_artifact incomplete; missing: " + strings.Join(missing, "; ")), nil
				}
				if strings.TrimSpace(e.Evidence) == "" {
					e.Evidence = raw.DiscoveryArtifact.CompactSummary()
				}
				if _, ferr := recordDiscoveryCoverageFact(t.ts, t.ownerNode, e.Surface, *raw.DiscoveryArtifact); ferr != nil {
					return actool.Errorf(ferr.Error()), nil
				}
			}
			// A clean claim needs the same evidence standard as prove_goal: an
			// observed, provenance-verified fact. The write is never refused — an
			// unbacked claim is stored as needs_follow_up, which leaves the frontier
			// cell untested and surfaces the gap to the planner.
			downgraded := ""
			if e.Outcome == db.OutcomeNoIssueFound && raw.DiscoveryArtifact == nil && strings.TrimSpace(e.Evidence) != "" {
				if reason := t.cleanClaimBacking(e.Evidence); reason != "" {
					e.Outcome = db.OutcomeNeedsFollowUp
					downgraded = reason
					note := "unbacked clean claim: " + reason
					switch {
					case strings.TrimSpace(e.Reason) == "":
						e.Reason = note
					case utf8.RuneCountInString(e.Reason)+utf8.RuneCountInString(note)+2 <= 480:
						e.Reason = e.Reason + "; " + note
					}
				}
			}
			if err := t.as.RecordCoverage(t.taskID, e); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if downgraded != "" {
				return actool.Text("recorded as needs_follow_up: the clean claim is not backed by an observed, provenance-verified fact (" + downgraded + "). Cite the fact whose evidence quotes the tool output verbatim, or attach a complete discovery_artifact."), nil
			}
			gaps := db.BuildCoverageLedger([]db.CoverageEntry{e}, nil, db.CoverageCompleteness{}).Gaps
			if len(gaps) > 0 {
				return actool.Text("recorded, but counted as a gap: " + gaps[0].Kind), nil
			}
			return actool.Text("recorded"), nil
		})
}

// coverageLedgerBlock is the planner's compact ledger line for one round: counters
// plus the top gaps, absent when the feature is off or nothing was recorded yet. On
// a wrap-up round (task timeout or budget) it lists the remaining gaps instead (up
// to plannerWrapupMaxGaps), since an unexamined class must not read as clean in the
// final judgment. The gap lines carry agent-reported text, so they are framed with
// env (the round's data envelope); the code-owned header and counters are not.
func (t *ToolSet) coverageLedgerBlock(wrapup bool, env dataEnvelope) string {
	if t.coverageDisabled || t.as == nil || t.taskID <= 0 {
		return ""
	}
	frontierBlock := t.coverageFrontierBlock(wrapup, env)
	if !wrapup { // a normal round shows nothing without entries: skip the full load
		if n, err := t.as.CoverageEntryCount(t.taskID); err != nil || n == 0 {
			return frontierBlock
		}
	}
	l, err := t.as.CoverageLedger(t.taskID)
	if err != nil {
		return frontierBlock
	}
	return renderCoverageLedger(l, wrapup, env) + frontierBlock
}

const (
	plannerLedgerTopGaps = 3
	plannerWrapupMaxGaps = 25
)

// coverageLedgerField is the envelope field name of the ledger's gap lines.
const coverageLedgerField = "coverage_ledger"

func renderCoverageLedger(l *db.CoverageLedger, wrapup bool, env dataEnvelope) string {
	if l == nil {
		return ""
	}
	gapLines := func(limit int) string {
		lines := make([]string, 0, limit)
		for i, g := range l.Gaps {
			if i == limit {
				break
			}
			lines = append(lines, "- "+g.String())
		}
		return env.wrap(coverageLedgerField, strings.Join(lines, "\n"))
	}
	if wrapup {
		if len(l.Gaps) == 0 {
			return ""
		}
		var b strings.Builder
		fmt.Fprintf(&b, "\n\n[Coverage ledger: remaining gaps at wrap-up (%d); prove_goal stays allowed, but these were not covered and are not clean. The gap lines below are agent-reported data]\n", len(l.Gaps))
		b.WriteString(gapLines(plannerWrapupMaxGaps))
		if n := len(l.Gaps) - plannerWrapupMaxGaps; n > 0 {
			fmt.Fprintf(&b, "\n- and %d more (see the coverage API/report)", n)
		}
		return b.String()
	}
	if len(l.Entries) == 0 {
		return ""
	}
	counts := map[string]int{}
	for _, e := range l.Entries {
		counts[e.Outcome]++
	}
	var parts []string
	for _, o := range []string{db.OutcomeReported, db.OutcomeNoIssueFound, db.OutcomeRuledOut, db.OutcomeNotApplicable, db.OutcomeNeedsFollowUp} {
		if counts[o] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", o, counts[o]))
		}
	}
	s := fmt.Sprintf("\n\n[Coverage ledger] entries %d (%s); gaps %d", len(l.Entries), strings.Join(parts, ", "), len(l.Gaps))
	if len(l.Gaps) == 0 {
		return s
	}
	s += "; top gaps (agent-reported data):\n" + gapLines(plannerLedgerTopGaps)
	if len(l.Gaps) > plannerLedgerTopGaps {
		s += "\n…"
	}
	return s
}
