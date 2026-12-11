package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The fact reference an agent writes is parsed tolerantly; anything that does
// not name a fact cannot carry a clean claim.
func TestCleanClaimBackingReferenceParsing(t *testing.T) {
	ts := NewToolSet(nil, "worker-1")
	for _, evidence := range []string{
		"tested 40 payloads, all clean",
		"intent 12",
		"traffic 7",
		"facts 12",
		"",
	} {
		if got := ts.cleanClaimBacking(evidence); !strings.Contains(got, "cites no fact id") {
			t.Errorf("cleanClaimBacking(%q) = %q, want a no-fact-id reason", evidence, got)
		}
	}
	// A fact id with no store behind it cannot be verified, and says so instead
	// of reading as clean. Multi-fact references are also parsed.
	for _, evidence := range []string{"fact 12", "fact#12", "fact_id=12", "FACT:12", "after fact 10, verified by fact 12"} {
		if got := ts.cleanClaimBacking(evidence); !strings.Contains(got, "verification is unavailable") {
			t.Errorf("cleanClaimBacking(%q) = %q, want an unavailable-verification reason", evidence, got)
		}
	}
}

// The payload-only branches of the gate mirror prove_goal: an unverified
// provenance, a non-observed confidence and a planted target_response source
// can never carry a clean claim. (The branches that need the store — activity
// and quoted-line checks — are covered by the PG tests.)
func TestObservedFactFailureDecisionTable(t *testing.T) {
	ts := NewToolSet(nil, "worker-1")
	cases := []struct {
		name    string
		payload string
		want    string
	}{
		{"missing provenance", `{"summary":"s","confidence":"observed","source":"tool_output"}`, "unverified provenance"},
		{"unverified provenance", `{"summary":"s","confidence":"observed","source":"tool_output","provenance":"unverified"}`, "unverified provenance"},
		{"legacy provenance value", `{"summary":"s","confidence":"observed","source":"tool_output","provenance":"worker"}`, "unverified provenance"},
		{"inferred confidence", `{"summary":"s","confidence":"inferred","source":"tool_output","provenance":"recorded_activity"}`, "confidence"},
		{"no confidence", `{"summary":"s","source":"tool_output","provenance":"recorded_activity"}`, "confidence"},
		{"planted source", `{"summary":"s","confidence":"observed","source":"target_response","provenance":"recorded_activity"}`, "target_response"},
		{"source/provenance mismatch", `{"summary":"s","confidence":"observed","source":"inference","provenance":"recorded_activity"}`, "cannot carry a clean claim"},
		{"unverified capability", `{"subtype":"capability","summary":"s","confidence":"observed","verified":false}`, "unverified capability"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := &db.Node{ID: 42, Kind: db.KindFact, State: "confirmed", Payload: json.RawMessage(tc.payload)}
			got := ts.observedFactFailure(node, 42)
			if !strings.Contains(got, tc.want) {
				t.Fatalf("observedFactFailure = %q, want a reason containing %q", got, tc.want)
			}
		})
	}
}

// A verified capability carries its own proof and is not re-checked here.
func TestObservedFactFailureAcceptsVerifiedCapability(t *testing.T) {
	ts := NewToolSet(nil, "worker-1")
	node := &db.Node{ID: 7, Kind: db.KindFact, State: "confirmed",
		Payload: json.RawMessage(`{"subtype":"capability","summary":"s","confidence":"observed","verified":true}`)}
	if got := ts.observedFactFailure(node, 7); got != "" {
		t.Fatalf("verified capability rejected: %q", got)
	}
}
