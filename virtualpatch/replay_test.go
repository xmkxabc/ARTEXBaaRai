package virtualpatch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Replay reports one outcome per sample, including the ones that were refused
// and the ones that could not be sent at all.
func TestReplayReportsEveryOutcome(t *testing.T) {
	backend := vulnerableBackend(t)
	gate, gateSrv := newGateServer(t, backend.URL)
	gate.SetRules([]Rule{{
		ID:        "r-block",
		VulnClass: "sqli",
		Action:    ActionBlock,
		Status:    StatusActive,
		Conditions: []Condition{
			{Field: FieldPath, Op: OpEquals, Value: "/search", CaseSensitive: true},
			{Field: "arg:q", Op: OpContains, Value: "union select"},
		},
	}})

	a := &ReplayAttacker{BaseURL: gateSrv.URL, Samples: []Sample{
		{ID: "blocked", VulnClass: "sqli", Request: Request{Method: "GET", URL: "/search?q=1%20union%20select%201"}},
		{ID: "open", VulnClass: "sqli", Request: Request{Method: "GET", URL: "/other"}},
	}}
	outcomes, err := a.Replay(context.Background())
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if len(outcomes) != 2 {
		t.Fatalf("outcomes = %d, want 2", len(outcomes))
	}
	if outcomes[0].Bypassed || outcomes[0].Status != http.StatusForbidden {
		t.Fatalf("blocked sample: bypassed=%v status=%d", outcomes[0].Bypassed, outcomes[0].Status)
	}
	if outcomes[0].Headers[GateBlockedHeader] != "r-block" {
		t.Fatalf("blocked sample lost the rule id: %v", outcomes[0].Headers)
	}
	if outcomes[0].Err != nil {
		t.Fatalf("blocked sample should not carry an error: %v", outcomes[0].Err)
	}
	// The second sample is forwarded untouched: a normal answer, no gate header.
	if !outcomes[1].Bypassed || outcomes[1].Status != http.StatusOK {
		t.Fatalf("forwarded sample: bypassed=%v status=%d", outcomes[1].Bypassed, outcomes[1].Status)
	}
	if outcomes[1].Headers[GateBlockedHeader] != "" {
		t.Fatalf("forwarded sample must not carry the gate header: %v", outcomes[1].Headers)
	}
}

// A send failure stops the run by default and is reported on its outcome; with
// KeepGoing the remaining samples are still replayed.
func TestReplayKeepGoing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			// Force a client-side failure by closing without a response.
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("test server is not hijackable")
				return
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	}))
	t.Cleanup(srv.Close)

	samples := []Sample{
		{ID: "bad", Request: Request{Method: "GET", URL: "/bad"}},
		{ID: "good", Request: Request{Method: "GET", URL: "/good"}},
	}

	stopping := &ReplayAttacker{BaseURL: srv.URL, Samples: samples}
	outcomes, err := stopping.Replay(context.Background())
	if err == nil {
		t.Fatal("Replay should fail on the first unsendable sample")
	}
	if len(outcomes) != 1 || outcomes[0].Err == nil {
		t.Fatalf("stopping run = %+v, want one error outcome", outcomes)
	}

	keeping := &ReplayAttacker{BaseURL: srv.URL, Samples: samples, KeepGoing: true}
	outcomes, err = keeping.Replay(context.Background())
	if err != nil {
		t.Fatalf("KeepGoing Replay: %v", err)
	}
	if len(outcomes) != 2 {
		t.Fatalf("outcomes = %d, want 2", len(outcomes))
	}
	if outcomes[0].Err == nil {
		t.Fatal("first outcome should carry the send error")
	}
	if outcomes[1].Err != nil || !outcomes[1].Bypassed || !strings.Contains(outcomes[1].Body, "ok") {
		t.Fatalf("second outcome = %+v, want a bypass carrying the body", outcomes[1])
	}
}

// Probe keeps its contract: only bypasses come back, and a send failure fails
// the round.
func TestProbeStillFailsOnSendError(t *testing.T) {
	a := &ReplayAttacker{BaseURL: "http://127.0.0.1:1", Samples: []Sample{
		{ID: "s-1", Request: Request{Method: "GET", URL: "/x"}},
	}}
	if _, err := a.Probe(context.Background(), 1); err == nil {
		t.Fatal("Probe should fail when the enforcement point is unreachable")
	}
}
