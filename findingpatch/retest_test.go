package findingpatch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/virtualpatch"
)

func backend(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(strings.ToLower(r.URL.Query().Get("q")), "union select") {
			_, _ = w.Write([]byte("user: admin\n"))
			return
		}
		_, _ = w.Write([]byte("search results\n"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func gateServer(t *testing.T, target string) (*virtualpatch.Gate, *httptest.Server) {
	t.Helper()
	gate, err := virtualpatch.NewGate(target)
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	srv := httptest.NewServer(gate)
	t.Cleanup(srv.Close)
	return gate, srv
}

func narrowRule() virtualpatch.Rule {
	return virtualpatch.Rule{
		ID: "r-narrow", VulnClass: "sqli", Action: virtualpatch.ActionBlock, Status: virtualpatch.StatusActive,
		Conditions: []virtualpatch.Condition{
			{Field: virtualpatch.FieldPath, Op: virtualpatch.OpEquals, Value: "/search/42", CaseSensitive: true},
			{Field: "arg:q", Op: virtualpatch.OpContains, Value: "union select"},
		},
	}
}

func broadRule() virtualpatch.Rule {
	return virtualpatch.Rule{
		ID: "r-broad", VulnClass: "sqli", Action: virtualpatch.ActionBlock, Status: virtualpatch.StatusActive,
		Conditions: []virtualpatch.Condition{
			{Field: virtualpatch.FieldPath, Op: virtualpatch.OpEquals, Value: "/search/42", CaseSensitive: true},
		},
	}
}

func proofAndBaseline() []db.FindingTrafficBinding {
	return []db.FindingTrafficBinding{
		binding("proof", RoleProof, "GET", "/search/42?q=1%20union%20select%20username--", proofHead, proofResp, nil, nil),
		binding("base", RoleBaseline, "GET", "/search/42?q=shoes", baseHead, baseResp, nil, nil),
	}
}

func retest(t *testing.T, baseURL string, bindings ...db.FindingTrafficBinding) RetestResult {
	t.Helper()
	r := &Retester{Source: newSource(t, &fakeBodies{t: t}, bindings...), BaseURL: baseURL}
	results, err := r.Retest(context.Background(), 7)
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	return results[0]
}

// With no rule in place the recorded exploit still works: reproduced, and the
// negative control is on record.
func TestRetestReproducedWithoutRules(t *testing.T) {
	_, srv := gateServer(t, backend(t).URL)
	res := retest(t, srv.URL, proofAndBaseline()...)
	if res.Verdict != VerdictReproduced {
		t.Fatalf("verdict = %q (%s)", res.Verdict, res.Summary)
	}
	if res.Bypasses != 1 || res.Blocked != 0 {
		t.Fatalf("bypasses=%d blocked=%d", res.Bypasses, res.Blocked)
	}
	if res.NegativeControl == "" || !strings.Contains(res.NegativeControl, "HTTP 200") {
		t.Fatalf("negative control = %q", res.NegativeControl)
	}
	if !strings.Contains(res.Evidence, "verdict: reproduced") {
		t.Fatalf("evidence does not state the verdict:\n%s", res.Evidence)
	}
}

// The patch holds: every proof request refused, the baseline still served.
func TestRetestFixedWhenPatchHoldsAndControlPasses(t *testing.T) {
	gate, srv := gateServer(t, backend(t).URL)
	gate.SetRules([]virtualpatch.Rule{narrowRule()})
	res := retest(t, srv.URL, proofAndBaseline()...)
	if res.Verdict != VerdictFixed {
		t.Fatalf("verdict = %q (%s)", res.Verdict, res.Summary)
	}
	if res.Blocked != 1 || res.Bypasses != 0 || res.ControlsBlocked != 0 {
		t.Fatalf("counts = %+v", res)
	}
	if !strings.Contains(res.Evidence, "r-narrow") {
		t.Fatalf("evidence should name the refusing rule:\n%s", res.Evidence)
	}
}

// A rule that also refuses the baseline is not a fix: the route may simply be
// broken, so the verdict stays inconclusive.
func TestRetestInconclusiveWhenControlIsRefused(t *testing.T) {
	gate, srv := gateServer(t, backend(t).URL)
	gate.SetRules([]virtualpatch.Rule{broadRule()})
	res := retest(t, srv.URL, proofAndBaseline()...)
	if res.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %q (%s)", res.Verdict, res.Summary)
	}
	if res.ControlsBlocked != 1 {
		t.Fatalf("controls blocked = %d, want 1", res.ControlsBlocked)
	}
}

// No baseline binding means no negative control, which the retester's bar
// requires before calling anything fixed.
func TestRetestInconclusiveWithoutBaseline(t *testing.T) {
	gate, srv := gateServer(t, backend(t).URL)
	gate.SetRules([]virtualpatch.Rule{narrowRule()})
	res := retest(t, srv.URL,
		binding("proof", RoleProof, "GET", "/search/42?q=1%20union%20select%20username--", proofHead, proofResp, nil, nil),
	)
	if res.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %q (%s)", res.Verdict, res.Summary)
	}
	if !strings.Contains(res.Summary, "negative control") {
		t.Fatalf("summary = %q", res.Summary)
	}
}

// An unreachable enforcement point proves nothing. It must never read as
// "fixed".
func TestRetestInconclusiveWhenEnforcementPointIsUnreachable(t *testing.T) {
	res := retest(t, "http://127.0.0.1:1", proofAndBaseline()...)
	if res.Verdict != VerdictInconclusive {
		t.Fatalf("verdict = %q (%s)", res.Verdict, res.Summary)
	}
	if res.SampleErrors == 0 {
		t.Fatalf("counts = %+v, want unsendable samples", res)
	}
}

// A finding with no proof traffic has nothing to replay.
func TestRetestInconclusiveWithoutProofTraffic(t *testing.T) {
	_, srv := gateServer(t, backend(t).URL)
	res := retest(t, srv.URL, binding("base", RoleBaseline, "GET", "/search/42?q=shoes", baseHead, baseResp, nil, nil))
	if res.Verdict != VerdictInconclusive || res.Samples != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestRetesterRequiresItsParts(t *testing.T) {
	if _, err := (&Retester{}).Retest(context.Background(), 7); err == nil {
		t.Fatal("a retester without a source must refuse to run")
	}
	r := &Retester{Source: &Source{Findings: &fakeFindings{}}}
	if _, err := r.Retest(context.Background(), 7); err == nil {
		t.Fatal("a retester without an enforcement point must refuse to run")
	}
}

func TestReportRendersEveryResult(t *testing.T) {
	_, srv := gateServer(t, backend(t).URL)
	r := &Retester{Source: newSource(t, &fakeBodies{t: t}, proofAndBaseline()...), BaseURL: srv.URL}
	results, err := r.Retest(context.Background(), 7)
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	doc := Report(results)
	if !strings.Contains(doc, "# Virtual-patch retest") || !strings.Contains(doc, "verdict: reproduced") {
		t.Fatalf("report =\n%s", doc)
	}
}
