package virtualpatch

import (
	"context"
	"strings"
	"testing"
	"time"
)

func fixedClock() func() time.Time {
	return func() time.Time { return time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC) }
}

func TestSynthesizeAnchorsRuleToArgumentAndRoute(t *testing.T) {
	s := &HeuristicSynth{Now: fixedClock()}
	sample := Sample{
		ID:        "s-1",
		VulnClass: "sqli",
		FindingID: 42,
		Request: Request{
			Method: "GET",
			URL:    "https://shop.example.com/search/42?q=1' union select username from users--",
		},
	}
	prop, err := s.Synthesize(context.Background(), []Sample{sample}, 1)
	if err != nil {
		t.Fatalf("Synthesize: %v", err)
	}
	if len(prop.Rules) != 1 || len(prop.Skipped) != 0 {
		t.Fatalf("want 1 rule and 0 skips, got %d rules / %d skips", len(prop.Rules), len(prop.Skipped))
	}
	rule := prop.Rules[0]
	if rule.ID != rule.Fingerprint() {
		t.Fatalf("ID %q is not the content fingerprint %q", rule.ID, rule.Fingerprint())
	}
	if rule.Status != StatusDraft || rule.Action != ActionBlock || rule.Round != 1 {
		t.Fatalf("unexpected lifecycle: %+v", rule)
	}
	if rule.FindingID != 42 || rule.Source != "s-1" {
		t.Fatalf("provenance lost: %+v", rule)
	}
	if got := rule.Conditions[0]; got.Field != FieldPath || got.Op != OpRegex || got.Value != `^/search/[^/]+$` {
		t.Fatalf("path condition = %+v, want a per-segment regex over /search/{n}", got)
	}
	var argCond *Condition
	for i := range rule.Conditions {
		if strings.HasPrefix(rule.Conditions[i].Field, ArgPrefix) {
			argCond = &rule.Conditions[i]
		}
	}
	if argCond == nil || argCond.Field != ArgPrefix+"q" || argCond.Value != "union select" {
		t.Fatalf("argument condition = %+v, want arg:q contains the payload marker", argCond)
	}
}

func TestSynthesizeSkipsSamplesWithoutSignature(t *testing.T) {
	s := &HeuristicSynth{Now: fixedClock()}
	samples := []Sample{
		{
			ID:        "logic-1",
			VulnClass: "idor",
			Request:   Request{Method: "GET", URL: "https://shop.example.com/orders/1001"},
		},
		{
			ID:        "no-path",
			VulnClass: "xss",
			Request:   Request{Method: "POST"},
		},
	}
	prop, err := s.Synthesize(context.Background(), samples, 1)
	if err != nil {
		t.Fatalf("Synthesize: %v", err)
	}
	if len(prop.Rules) != 0 {
		t.Fatalf("want no rules, got %d: %+v", len(prop.Rules), prop.Rules)
	}
	if len(prop.Skipped) != 2 {
		t.Fatalf("want 2 skips, got %+v", prop.Skipped)
	}
	if !strings.Contains(prop.Skipped[0].Reason, "business-logic") {
		t.Fatalf("skip reason should explain the class has no request-side signature: %q", prop.Skipped[0].Reason)
	}
}

func TestSynthesizeDeduplicatesWithinProposal(t *testing.T) {
	s := &HeuristicSynth{Now: fixedClock()}
	sample := Sample{
		ID:        "s-1",
		VulnClass: "xss",
		Request: Request{
			Method:  "POST",
			URL:     "https://shop.example.com/comment",
			Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			Body:    "body=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
		},
	}
	prop, err := s.Synthesize(context.Background(), []Sample{sample, sample}, 1)
	if err != nil {
		t.Fatalf("Synthesize: %v", err)
	}
	if len(prop.Rules) != 1 {
		t.Fatalf("identical samples must yield one rule, got %d", len(prop.Rules))
	}
}

func TestSynthesizeUsesPathMarkerForTraversal(t *testing.T) {
	s := &HeuristicSynth{Now: fixedClock()}
	sample := Sample{
		ID:        "trav-1",
		VulnClass: "path_traversal",
		Request:   Request{Method: "GET", URL: "https://files.example.com/download/../../etc/passwd"},
	}
	prop, err := s.Synthesize(context.Background(), []Sample{sample}, 2)
	if err != nil {
		t.Fatalf("Synthesize: %v", err)
	}
	if len(prop.Rules) != 1 {
		t.Fatalf("want 1 rule, got %d (skips: %+v)", len(prop.Rules), prop.Skipped)
	}
	found := false
	for _, c := range prop.Rules[0].Conditions {
		if c.Field == FieldPath && c.Op == OpContains && c.Value == "/etc/passwd" {
			found = true
		}
	}
	if !found {
		t.Fatalf("want a path payload condition, got %+v", prop.Rules[0].Conditions)
	}
}

func TestSynthesizeHonoursContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := (&HeuristicSynth{}).Synthesize(ctx, []Sample{{ID: "x"}}, 1)
	if err == nil {
		t.Fatal("cancelled context must stop synthesis")
	}
}
