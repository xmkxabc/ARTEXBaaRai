package agent

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// coverageFixture builds a task with one recorded tool_result activity, so a
// fact can be tied to it the way record_fact does.
func coverageFixture(t *testing.T) (*db.DB, *ToolSet, int64) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("coverage evidence", "exercise the clean-claim gate", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	s := d.Exploration(task.ExplorationID)
	as := d.Assets()
	tsx := NewToolSet(s, "worker-1")
	tsx.SetTaskID(task.ID)
	tsx.SetAssetStore(as, as.Companies())
	intent := addGuardNode(t, s, db.KindIntent, map[string]any{"text": "test /q for sqli"}, "running")
	tsx.SetOwnerNode(intent)
	if _, err := s.AppendActivity(db.Activity{
		NodeID: &intent, Worker: "worker-1", Kind: "tool_result", Tool: "Bash",
		Detail: "curl -si 'http://t/q?id=1'\nHTTP/1.1 200 OK\nno SQL error in the response body",
	}); err != nil {
		t.Fatal(err)
	}
	return d, tsx, task.ID
}

func recordFactID(t *testing.T, tsx *ToolSet, input string) int64 {
	t.Helper()
	res := callGuardTool(t, tsx.recordFact(), input)
	out := res.Flatten()
	if res.IsError || !strings.HasPrefix(out, "fact recorded: ") {
		t.Fatalf("record_fact failed: %q", out)
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(out, "fact recorded: "), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func storedCoverageOutcome(t *testing.T, d *db.DB, taskID int64, surface string) string {
	t.Helper()
	var outcome string
	if err := d.QueryRow(`SELECT outcome FROM coverage_ledger WHERE task_id=$1 AND surface=$2`, taskID, surface).Scan(&outcome); err != nil {
		t.Fatalf("coverage row for %s: %v", surface, err)
	}
	return outcome
}

// A clean claim closes a frontier cell exactly like prove_goal closes a goal, so
// it needs the same evidence: an observed fact with server-verified provenance.
// Free text, a paraphrased fact and a fact that does not exist must not read as
// clean — and must still be recorded, as needs_follow_up.
func TestCoverageCleanClaimNeedsObservedFact(t *testing.T) {
	d, tsx, taskID := coverageFixture(t)

	tied := recordFactID(t, tsx, `{"summary":"no SQL error on /q?id=1","evidence":"no SQL error in the response body","confidence":"observed","source":"tool_output"}`)
	loose := recordFactID(t, tsx, `{"summary":"/q looks clean","evidence":"the response looked fine","confidence":"observed","source":"tool_output"}`)

	cases := []struct {
		name     string
		surface  string
		evidence string
		wantGap  bool
		wantText string
	}{
		{"observed tied fact", "/q-tied", "fact " + strconv.FormatInt(tied, 10), false, ""},
		{"unverified fact", "/q-loose", "fact " + strconv.FormatInt(loose, 10), true, "unverified provenance"},
		{"free text", "/q-text", "tested 40 payloads, all clean", true, "cites no fact id"},
		{"missing fact", "/q-missing", "fact 999999", true, "not a fact node"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := callGuardTool(t, tsx.recordCoverage(),
				`{"surface":"`+tc.surface+`","risk_area":"sqli","outcome":"no_issue_found","evidence":"`+tc.evidence+`"}`)
			if res.IsError {
				t.Fatalf("record_coverage must never refuse the write: %q", res.Flatten())
			}
			out := res.Flatten()
			outcome := storedCoverageOutcome(t, d, taskID, tc.surface)
			if !tc.wantGap {
				if outcome != db.OutcomeNoIssueFound {
					t.Fatalf("outcome = %q, want no_issue_found (%q)", outcome, out)
				}
				if strings.Contains(out, "needs_follow_up") {
					t.Fatalf("backed claim was downgraded: %q", out)
				}
				return
			}
			if outcome != db.OutcomeNeedsFollowUp {
				t.Fatalf("outcome = %q, want needs_follow_up (%q)", outcome, out)
			}
			if !strings.Contains(out, "recorded as needs_follow_up") || !strings.Contains(out, tc.wantText) {
				t.Fatalf("response must name the reason %q: %q", tc.wantText, out)
			}
		})
	}
}

// The discovery artifact is structured evidence of what was run, so an entry
// carrying a complete one keeps its clean claim.
func TestCoverageCleanClaimKeepsDiscoveryArtifact(t *testing.T) {
	d, tsx, taskID := coverageFixture(t)
	res := callGuardTool(t, tsx.recordCoverage(), `{
		"surface": "https://main.lab.local/",
		"risk_area": "route_discovery",
		"outcome": "no_issue_found",
		"evidence": "full 5-part discovery",
		"discovery_artifact": {
			"wordlist_run": {"wordlist": "skills/api-recon/wordlists/api.txt", "entries_tested": 126, "discovered": ["/api/v1/users"]},
			"nested_paths": ["/api/v1/users/profile"],
			"parameters_tested": ["id", "role"],
			"method_matrix": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
			"static_docs_js_reviewed": ["/docs", "/static/app.js"]
		}
	}`)
	if res.IsError {
		t.Fatalf("record_coverage: %q", res.Flatten())
	}
	if strings.Contains(res.Flatten(), "recorded as needs_follow_up") {
		t.Fatalf("artifact-backed claim was downgraded: %q", res.Flatten())
	}
	if got := storedCoverageOutcome(t, d, taskID, "https://main.lab.local/"); got != db.OutcomeNoIssueFound {
		t.Fatalf("outcome = %q, want no_issue_found", got)
	}
}

// An entry with no evidence at all keeps its existing behaviour: recorded, and
// counted as a missing_evidence gap.
func TestCoverageMissingEvidenceUnchanged(t *testing.T) {
	d, tsx, taskID := coverageFixture(t)
	res := callGuardTool(t, tsx.recordCoverage(), `{"surface":"/q","risk_area":"sqli","outcome":"no_issue_found"}`)
	if res.IsError || !strings.Contains(res.Flatten(), "missing_evidence") {
		t.Fatalf("result = %+v", res)
	}
	if got := storedCoverageOutcome(t, d, taskID, "/q"); got != db.OutcomeNoIssueFound {
		t.Fatalf("outcome = %q, want no_issue_found", got)
	}
}
