package virtualpatch

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

type scriptedAttacker struct {
	rounds map[int][]Sample
	calls  []int
}

func (a *scriptedAttacker) Probe(_ context.Context, round int) ([]Sample, error) {
	a.calls = append(a.calls, round)
	return a.rounds[round], nil
}

type recordingActivator struct {
	activated [][]Rule
}

func (a *recordingActivator) Activate(_ context.Context, rules []Rule) error {
	a.activated = append(a.activated, rules)
	return nil
}

func (a *recordingActivator) Deactivate(context.Context, []Rule) error { return nil }

func sqliSample() Sample {
	return Sample{
		ID:        "s-1",
		VulnClass: "sqli",
		Request: Request{
			Method: "GET",
			URL:    "https://shop.example.com/search/42?q=1'%20union%20select%20username--",
		},
	}
}

func TestEngineConvergesAndNeverBlocksNormalTraffic(t *testing.T) {
	attacker := &scriptedAttacker{rounds: map[int][]Sample{1: {sqliSample()}}}
	activator := &recordingActivator{}
	var ledger bytes.Buffer

	e := &Engine{
		Synth:     &HeuristicSynth{Now: fixedClock()},
		Validator: &Validator{},
		Attacker:  attacker,
		Activator: activator,
		Corpus:    benignCorpus(),
		MaxRounds: 5,
		Ledger:    NewLedger(&ledger),
		Reviewer:  "ci-shadow-gate",
	}
	rep, err := e.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !rep.Converged || rep.StoppedBecause != "no bypass remained" {
		t.Fatalf("expected convergence, got converged=%v (%s)", rep.Converged, rep.StoppedBecause)
	}
	if len(rep.Rounds) != 2 {
		t.Fatalf("want 2 rounds, got %d", len(rep.Rounds))
	}
	if rep.Rounds[0].Activated != 1 || rep.Rounds[0].Approved != 1 || rep.Rounds[0].Rejected != 0 {
		t.Fatalf("round 1 = %+v", rep.Rounds[0])
	}
	if len(rep.FinalRules) != 1 || rep.FinalRules[0].Status != StatusActive {
		t.Fatalf("final rules = %+v", rep.FinalRules)
	}
	if rep.FalseBlocks != 0 || rep.FalsePositiveRate != 0 {
		t.Fatalf("shadow gate must hold at zero false blocks: %+v", rep)
	}
	if len(activator.activated) != 1 || len(activator.activated[0]) != 1 {
		t.Fatalf("activator calls = %+v", activator.activated)
	}
	if !strings.Contains(ledger.String(), `"decision":"APPROVE"`) || !strings.Contains(ledger.String(), `"reviewer":"ci-shadow-gate"`) {
		t.Fatalf("ledger must record the approving decision and its reviewer: %s", ledger.String())
	}
}

func TestEngineRejectsRuleThatWouldBreakNormalTraffic(t *testing.T) {
	corpus := benignCorpus()
	corpus.Requests = append(corpus.Requests, Request{
		Method: "GET",
		URL:    "https://shop.example.com/search/42?q=union%20select%20tutorial",
	})
	activator := &recordingActivator{}
	var ledger bytes.Buffer

	e := &Engine{
		Synth:     &HeuristicSynth{Now: fixedClock()},
		Attacker:  &scriptedAttacker{rounds: map[int][]Sample{1: {sqliSample()}}},
		Activator: activator,
		Corpus:    corpus,
		MaxRounds: 4,
		Ledger:    NewLedger(&ledger),
	}
	rep, err := e.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Converged {
		t.Fatal("a rejected rule set must not be reported as converged")
	}
	if rep.StoppedBecause != "every proposed rule failed the shadow gate" {
		t.Fatalf("stop reason = %q", rep.StoppedBecause)
	}
	if rep.Rounds[0].Rejected != 1 || rep.Rounds[0].Activated != 0 {
		t.Fatalf("round 1 = %+v", rep.Rounds[0])
	}
	if len(activator.activated) != 0 {
		t.Fatal("a rule that failed the gate must never be activated")
	}
	if rep.FalseBlocks == 0 || rep.FalsePositiveRate <= 0 {
		t.Fatalf("false blocks must be reported: %+v", rep)
	}
	if !strings.Contains(ledger.String(), `"decision":"REJECT"`) {
		t.Fatalf("ledger must record the rejection: %s", ledger.String())
	}
}

func TestEngineStopsWhenNoNewRuleCanBeDerived(t *testing.T) {
	sample := sqliSample()
	attacker := &scriptedAttacker{rounds: map[int][]Sample{1: {sample}, 2: {sample}, 3: {sample}}}
	e := &Engine{
		Synth:     &HeuristicSynth{Now: fixedClock()},
		Attacker:  attacker,
		Activator: &recordingActivator{},
		Corpus:    benignCorpus(),
		MaxRounds: 5,
	}
	rep, err := e.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Converged {
		t.Fatal("an unblockable bypass must not be reported as converged")
	}
	if rep.StoppedBecause != "no new rule could be derived from the remaining bypasses" {
		t.Fatalf("stop reason = %q", rep.StoppedBecause)
	}
	if len(rep.Rounds) != 2 {
		t.Fatalf("the loop must stop instead of re-proposing the same rule: %d rounds", len(rep.Rounds))
	}
	if len(rep.FinalRules) != 1 {
		t.Fatalf("dedupe by fingerprint failed: %+v", rep.FinalRules)
	}
}

func TestEngineReportsBudgetExhaustion(t *testing.T) {
	samples := map[int][]Sample{}
	for i := 1; i <= 6; i++ {
		samples[i] = []Sample{{
			ID:        "s",
			VulnClass: "xss",
			Request: Request{
				Method: "GET",
				URL:    "https://shop.example.com/p" + string(rune('a'+i)) + "?x=<script>",
			},
		}}
	}
	e := &Engine{
		Synth:     &HeuristicSynth{Now: fixedClock()},
		Attacker:  &scriptedAttacker{rounds: samples},
		Activator: &recordingActivator{},
		Corpus:    benignCorpus(),
		MaxRounds: 3,
	}
	rep, err := e.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Converged || !strings.Contains(rep.StoppedBecause, "round budget") {
		t.Fatalf("want budget exhaustion, got converged=%v (%s)", rep.Converged, rep.StoppedBecause)
	}
	if len(rep.Rounds) != 3 {
		t.Fatalf("want 3 rounds, got %d", len(rep.Rounds))
	}
}

func TestEngineRequiresItsParts(t *testing.T) {
	cases := map[string]*Engine{
		"no synthesizer": {Attacker: &scriptedAttacker{}, Corpus: benignCorpus()},
		"no attacker":    {Synth: &HeuristicSynth{}, Corpus: benignCorpus()},
		"no corpus":      {Synth: &HeuristicSynth{}, Attacker: &scriptedAttacker{}},
	}
	for name, e := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := e.Run(context.Background()); err == nil {
				t.Fatal("incomplete engine must refuse to run")
			}
		})
	}
}

func TestEnginePropagatesProbeError(t *testing.T) {
	e := &Engine{
		Synth: &HeuristicSynth{},
		Attacker: attackerFunc(func(context.Context, int) ([]Sample, error) {
			return nil, errors.New("target unreachable")
		}),
		Corpus: benignCorpus(),
	}
	_, err := e.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "target unreachable") {
		t.Fatalf("probe failure must surface: %v", err)
	}
}

type attackerFunc func(context.Context, int) ([]Sample, error)

func (f attackerFunc) Probe(ctx context.Context, round int) ([]Sample, error) { return f(ctx, round) }
