package virtualpatch

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func vulnerableBackend(t *testing.T) *httptest.Server {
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

func newGateServer(t *testing.T, target string) (*Gate, *httptest.Server) {
	t.Helper()
	gate, err := NewGate(target)
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	srv := httptest.NewServer(gate)
	t.Cleanup(srv.Close)
	return gate, srv
}

// The whole loop, end to end: a vulnerable backend, the gate in front of it, a
// replayed bypass, a rule derived from it, the shadow gate, activation, and a
// retest that no longer gets through.
func TestEngineClosesLoopThroughGate(t *testing.T) {
	backend := vulnerableBackend(t)
	gate, gateSrv := newGateServer(t, backend.URL)

	seed := Sample{ID: "s-1", VulnClass: "sqli", Request: Request{
		Method: "GET",
		URL:    "https://shop.example.com/search/42?q=1'%20union%20select%20username--",
	}}
	var ledger bytes.Buffer
	e := &Engine{
		Synth:     &HeuristicSynth{Now: fixedClock()},
		Attacker:  &ReplayAttacker{BaseURL: gateSrv.URL, Samples: []Sample{seed}},
		Activator: NewGateActivator(gate),
		Corpus:    benignCorpus(),
		MaxRounds: 5,
		Ledger:    NewLedger(&ledger),
	}
	rep, err := e.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !rep.Converged {
		t.Fatalf("loop did not converge: %s (rounds %+v)", rep.StoppedBecause, rep.Rounds)
	}
	if len(rep.Rounds) < 2 || rep.Rounds[0].Bypasses != 1 || rep.Rounds[0].Activated != 1 {
		t.Fatalf("round 1 = %+v", rep.Rounds[0])
	}
	if len(rep.FinalRules) != 1 || rep.FalseBlocks != 0 {
		t.Fatalf("final rules=%d false blocks=%d", len(rep.FinalRules), rep.FalseBlocks)
	}
	if gate.Blocked() == 0 {
		t.Fatal("the gate never refused the retest")
	}

	// The enforced path is blocked, and normal traffic still reaches the target.
	resp, err := http.Get(gateSrv.URL + "/search/42?q=1'%20union%20select%20username--")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get(GateBlockedHeader) == "" {
		t.Fatalf("blocked request = %d, header %q", resp.StatusCode, resp.Header.Get(GateBlockedHeader))
	}
	ok, err := http.Get(gateSrv.URL + "/search/42?q=shoes")
	if err != nil {
		t.Fatal(err)
	}
	ok.Body.Close()
	if ok.StatusCode != http.StatusOK {
		t.Fatalf("benign request = %d, want 200", ok.StatusCode)
	}
}

// A rule that would block normal traffic is rejected, so the gate stays empty
// and the loop reports that it could not converge.
func TestEngineDoesNotActivateRejectedRuleThroughGate(t *testing.T) {
	backend := vulnerableBackend(t)
	gate, gateSrv := newGateServer(t, backend.URL)

	corpus := benignCorpus()
	corpus.Requests = append(corpus.Requests, Request{
		Method: "GET",
		URL:    "https://shop.example.com/search/42?q=union%20select%20tutorial",
	})
	seed := Sample{ID: "s-1", VulnClass: "sqli", Request: Request{
		Method: "GET",
		URL:    "https://shop.example.com/search/42?q=1'%20union%20select%20username--",
	}}
	e := &Engine{
		Synth:     &HeuristicSynth{Now: fixedClock()},
		Attacker:  &ReplayAttacker{BaseURL: gateSrv.URL, Samples: []Sample{seed}},
		Activator: NewGateActivator(gate),
		Corpus:    corpus,
		MaxRounds: 4,
	}
	rep, err := e.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Converged || rep.Rounds[0].Rejected != 1 {
		t.Fatalf("want a rejection and no convergence, got %+v", rep.Rounds[0])
	}
	if len(gate.Rules()) != 0 {
		t.Fatalf("a rejected rule reached the gate: %+v", gate.Rules())
	}
}

func TestGateBlocksMatchingAndForwardsRest(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 0)
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(r.Body)
		body = buf.Bytes()
		_, _ = w.Write([]byte("echo:" + string(body)))
	}))
	defer backend.Close()
	gate, gateSrv := newGateServer(t, backend.URL)

	gate.SetRules([]Rule{{
		ID: "r1", VulnClass: "path_traversal", Action: ActionBlock,
		Conditions: []Condition{{Field: ArgPrefix + "file", Op: OpContains, Value: "../"}},
	}})

	blocked, err := http.PostForm(gateSrv.URL+"/download", map[string][]string{"file": {"../../etc/passwd"}})
	if err != nil {
		t.Fatal(err)
	}
	blocked.Body.Close()
	if blocked.StatusCode != http.StatusForbidden || blocked.Header.Get(GateBlockedHeader) != "r1" {
		t.Fatalf("form body rule did not block: %d %q", blocked.StatusCode, blocked.Header.Get(GateBlockedHeader))
	}

	passed, err := http.PostForm(gateSrv.URL+"/download", map[string][]string{"file": {"report.pdf"}})
	if err != nil {
		t.Fatal(err)
	}
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(passed.Body)
	passed.Body.Close()
	if passed.StatusCode != http.StatusOK || !strings.Contains(buf.String(), "report.pdf") {
		t.Fatalf("benign form post was not forwarded intact: %d %q", passed.StatusCode, buf.String())
	}
	if gate.Errors() != 0 {
		t.Fatalf("gate recorded %d evaluation errors", gate.Errors())
	}
}

// A replay keeps the sample's encoded path byte-for-byte, so an exploit that
// only survives in its encoded form is still replayed as such.
func TestReplayPreservesEncodedPath(t *testing.T) {
	got := rawPathQuery("https://files.example.com/download/%2e%2e%2f%2e%2e%2fetc%2fpasswd?x=1")
	if got != "/download/%2e%2e%2f%2e%2e%2fetc%2fpasswd?x=1" {
		t.Fatalf("rawPathQuery = %q", got)
	}
	if got := rawPathQuery("search?q=1"); got != "/search?q=1" {
		t.Fatalf("relative rawPathQuery = %q", got)
	}
}

// A detector can express a target-specific success condition instead of the
// gate's own block signature.
func TestMarkerBypassDetector(t *testing.T) {
	backend := vulnerableBackend(t)
	gate, gateSrv := newGateServer(t, backend.URL)
	seed := Sample{ID: "s-1", VulnClass: "sqli", Request: Request{
		Method: "GET", URL: "https://shop.example.com/search/42?q=union%20select%20username",
	}}
	attacker := &ReplayAttacker{
		BaseURL: gateSrv.URL,
		Samples: []Sample{seed},
		Detect:  MarkerBypassDetector("user: admin"),
	}
	got, err := attacker.Probe(context.Background(), 1)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if len(got) != 1 || got[0].Response.Status != http.StatusOK {
		t.Fatalf("marker detector = %+v", got)
	}

	gate.SetRules([]Rule{{
		ID: "r1", VulnClass: "sqli", Action: ActionBlock,
		Conditions: []Condition{{Field: ArgPrefix + "q", Op: OpContains, Value: "union select"}},
	}})
	got, err = attacker.Probe(context.Background(), 2)
	if err != nil {
		t.Fatalf("Probe after activation: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("blocked request still reported as a bypass: %+v", got)
	}
}
