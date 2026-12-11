package virtualpatch

import (
	"context"
	"errors"
	"fmt"
	"sort"
)

// Attacker re-probes the protected application. Round 1 is the baseline: it
// returns the exchanges that succeed with no virtual patch in place. Later
// rounds are the retest that decides whether the activated rules converged.
type Attacker interface {
	Probe(ctx context.Context, round int) ([]Sample, error)
}

// Activator hot-reloads rules into the enforcement point (a WAF, a reverse
// proxy, an application firewall). Activation must be reversible.
type Activator interface {
	Activate(ctx context.Context, rules []Rule) error
	Deactivate(ctx context.Context, rules []Rule) error
}

// RefiningSynthesizer is an optional extension of Synthesizer that can narrow
// candidate rules using the colliding normal-traffic requests reported by the
// shadow gate.
type RefiningSynthesizer interface {
	Synthesizer
	SynthesizeWithFeedback(ctx context.Context, samples []Sample, round int, rejected []Verdict) (Proposal, error)
}

// Engine drives the loop: probe, synthesise, shadow-validate, activate, retest.
type Engine struct {
	Synth     Synthesizer
	Validator *Validator
	Attacker  Attacker
	// Activator may be nil, which makes the run a dry run: rules are proposed
	// and shadow-validated but never enforced.
	Activator Activator
	Corpus    *Corpus
	// MaxRounds caps the iterations. Defaults to 8, the point where the
	// published DVWA run had already held six consecutive zero-bypass rounds.
	MaxRounds int
	// EnableRefinement feeds shadow-rejected verdicts back into a
	// RefiningSynthesizer so colliding rules can be automatically narrowed
	// within the same round instead of halting immediately.
	EnableRefinement bool
	// MaxRefinements caps refinement attempts per round when EnableRefinement
	// is true. Defaults to 2.
	MaxRefinements int
	Ledger         *Ledger
	Reviewer       string
}

// RoundReport is what one iteration produced.
type RoundReport struct {
	Round     int      `json:"round"`
	Bypasses  int      `json:"bypasses"`
	Proposed  int      `json:"proposed"`
	Approved  int      `json:"approved"`
	Rejected  int      `json:"rejected"`
	Skipped   int      `json:"skipped"`
	Activated int      `json:"activated"`
	RuleIDs   []string `json:"rule_ids,omitempty"`
	Notes     []string `json:"notes,omitempty"`
}

// Report is the whole run: the metrics that matter are the number of rounds to
// converge, the size of the final rule set and the false-block count, which
// must stay at zero.
type Report struct {
	Rounds            []RoundReport `json:"rounds"`
	Converged         bool          `json:"converged"`
	StoppedBecause    string        `json:"stopped_because,omitempty"`
	FinalRules        []Rule        `json:"final_rules"`
	NormalRequests    int           `json:"normal_requests"`
	FalseBlocks       int           `json:"false_blocks"`
	FalsePositiveRate float64       `json:"false_positive_rate"`
}

func (e *Engine) maxRounds() int {
	if e.MaxRounds > 0 {
		return e.MaxRounds
	}
	return 8
}

// Run executes the loop until the attacker finds nothing, the round budget is
// spent, or a round can make no progress.
func (e *Engine) Run(ctx context.Context) (*Report, error) {
	if e.Synth == nil {
		return nil, errors.New("engine needs a synthesizer")
	}
	if e.Attacker == nil {
		return nil, errors.New("engine needs an attacker")
	}
	if e.Corpus == nil || len(e.Corpus.Requests) == 0 {
		return nil, errors.New("engine needs a non-empty normal-traffic corpus")
	}
	validator := e.Validator
	if validator == nil {
		validator = &Validator{}
	}

	rep := &Report{NormalRequests: len(e.Corpus.Requests)}
	active := make(map[string]Rule)

	for round := 1; round <= e.maxRounds(); round++ {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		samples, err := e.Attacker.Probe(ctx, round)
		if err != nil {
			return rep, fmt.Errorf("round %d probe: %w", round, err)
		}
		rr := RoundReport{Round: round, Bypasses: len(samples)}
		if len(samples) == 0 {
			rep.Rounds = append(rep.Rounds, rr)
			rep.Converged = true
			rep.StoppedBecause = "no bypass remained"
			break
		}

		prop, err := e.Synth.Synthesize(ctx, samples, round)
		if err != nil {
			return rep, fmt.Errorf("round %d synthesize: %w", round, err)
		}
		rr.Skipped = len(prop.Skipped)
		for _, s := range prop.Skipped {
			rr.Notes = append(rr.Notes, fmt.Sprintf("skipped %s: %s", s.SampleID, s.Reason))
		}

		fresh := make([]Rule, 0, len(prop.Rules))
		seen := make(map[string]bool, len(prop.Rules))
		for _, r := range prop.Rules {
			fp := r.Fingerprint()
			if _, exists := active[fp]; exists || seen[fp] {
				continue
			}
			seen[fp] = true
			r.ID = fp
			fresh = append(fresh, r)
		}
		rr.Proposed = len(fresh)
		if len(fresh) == 0 {
			rep.Rounds = append(rep.Rounds, rr)
			rep.StoppedBecause = "no new rule could be derived from the remaining bypasses"
			break
		}

		verdicts, err := validator.Validate(ctx, fresh, e.Corpus)
		if err != nil {
			return rep, fmt.Errorf("round %d shadow: %w", round, err)
		}
		approved := make([]Rule, 0, len(verdicts))
		var rejectedVerdicts []Verdict
		tried := make(map[string]bool, len(fresh))
		for _, r := range fresh {
			tried[r.ID] = true
		}
		recordVerdicts := func(vs []Verdict) error {
			rejectedVerdicts = rejectedVerdicts[:0]
			for _, v := range vs {
				decision := DecisionReject
				if v.Passed {
					decision = DecisionApprove
					approved = append(approved, v.Rule)
					rr.Approved++
				} else {
					rr.Rejected++
					rep.FalseBlocks += v.Result.Matched
					rejectedVerdicts = append(rejectedVerdicts, v)
					rr.Notes = append(rr.Notes, fmt.Sprintf("rejected %s: %s", v.Rule.ID, v.Reason))
				}
				if err := e.Ledger.Record(LedgerEntry{
					Round:    round,
					RuleID:   v.Rule.ID,
					Decision: decision,
					Reviewer: e.Reviewer,
					Note:     v.Reason,
				}); err != nil {
					return err
				}
			}
			return nil
		}
		if err := recordVerdicts(verdicts); err != nil {
			return rep, fmt.Errorf("round %d ledger: %w", round, err)
		}

		// Optional closed-loop shadow-rejection refinement: feed colliding
		// verdicts back into a RefiningSynthesizer to narrow rejected rules.
		if e.EnableRefinement && len(rejectedVerdicts) > 0 {
			if refiner, ok := e.Synth.(RefiningSynthesizer); ok {
				maxRef := e.MaxRefinements
				if maxRef <= 0 {
					maxRef = 2
				}
				for attempt := 0; attempt < maxRef && len(rejectedVerdicts) > 0; attempt++ {
					refined, rerr := refiner.SynthesizeWithFeedback(ctx, samples, round, rejectedVerdicts)
					if rerr != nil {
						return rep, fmt.Errorf("round %d refine: %w", round, rerr)
					}
					var next []Rule
					for _, r := range refined.Rules {
						fp := r.Fingerprint()
						if _, exists := active[fp]; exists || tried[fp] {
							continue
						}
						tried[fp] = true
						r.ID = fp
						next = append(next, r)
					}
					if len(next) == 0 {
						break
					}
					rr.Proposed += len(next)
					refVerdicts, verr := validator.Validate(ctx, next, e.Corpus)
					if verr != nil {
						return rep, fmt.Errorf("round %d refine shadow: %w", round, verr)
					}
					if lerr := recordVerdicts(refVerdicts); lerr != nil {
						return rep, fmt.Errorf("round %d refine ledger: %w", round, lerr)
					}
				}
			}
		}
		if len(approved) == 0 {
			rep.Rounds = append(rep.Rounds, rr)
			rep.StoppedBecause = "every proposed rule failed the shadow gate"
			break
		}

		if e.Activator != nil {
			if err := e.Activator.Activate(ctx, approved); err != nil {
				return rep, fmt.Errorf("round %d activate: %w", round, err)
			}
		}
		for _, r := range approved {
			r.Status = StatusActive
			active[r.ID] = r
			rr.RuleIDs = append(rr.RuleIDs, r.ID)
		}
		sort.Strings(rr.RuleIDs)
		rr.Activated = len(approved)
		rep.Rounds = append(rep.Rounds, rr)
	}

	rep.FinalRules = make([]Rule, 0, len(active))
	for _, r := range active {
		rep.FinalRules = append(rep.FinalRules, r)
	}
	sort.Slice(rep.FinalRules, func(i, j int) bool { return rep.FinalRules[i].ID < rep.FinalRules[j].ID })
	if rep.NormalRequests > 0 {
		rep.FalsePositiveRate = float64(rep.FalseBlocks) / float64(rep.NormalRequests)
	}
	if !rep.Converged && rep.StoppedBecause == "" {
		rep.StoppedBecause = fmt.Sprintf("round budget of %d exhausted", e.maxRounds())
	}
	return rep, nil
}
