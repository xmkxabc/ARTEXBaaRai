package virtualpatch

import (
	"context"
	"fmt"
)

// ShadowResult is what one rule did to the normal-traffic corpus.
type ShadowResult struct {
	RuleID       string   `json:"rule_id"`
	Evaluated    int      `json:"evaluated"`
	RouteCovered int      `json:"route_covered"`
	Matched      int      `json:"matched"`
	Examples     []string `json:"examples,omitempty"`
	// MatchedRequests keeps up to MaxExamples colliding requests so a refining
	// synthesizer can automatically narrow a rejected rule.
	MatchedRequests []Request `json:"-"`
}

// Verdict is the shadow gate's decision on one rule.
type Verdict struct {
	Rule   Rule         `json:"rule"`
	Result ShadowResult `json:"result"`
	Passed bool         `json:"passed"`
	Reason string       `json:"reason"`
}

// Validator replays normal traffic against candidate rules. The gate is
// deliberately strict: one normal request that the rule would block fails the
// rule, because a virtual patch that breaks the business will be switched off
// by the next operator on call and then protects nothing.
type Validator struct {
	// MaxExamples caps how many blocked normal requests are reported per rule.
	MaxExamples int
	// MinRouteSamples optionally requires at least this many corpus requests to
	// match the rule's route/method scope (FieldPath + FieldMethod). When 0,
	// route coverage is still computed and reported in ShadowResult.RouteCovered
	// but does not fail the verdict.
	MinRouteSamples int
	// HealthCheck optionally probes the protected service. A failure fails the
	// gate even when no normal request matched.
	HealthCheck func(context.Context) error
}

func (v *Validator) maxExamples() int {
	if v.MaxExamples > 0 {
		return v.MaxExamples
	}
	return 5
}

// Validate runs every rule against every corpus request and returns one verdict
// per rule, in input order.
func (v *Validator) Validate(ctx context.Context, rules []Rule, corpus *Corpus) ([]Verdict, error) {
	if corpus == nil || len(corpus.Requests) == 0 {
		return nil, fmt.Errorf("shadow validation needs a non-empty normal-traffic corpus")
	}
	out := make([]Verdict, 0, len(rules))
	for _, rule := range rules {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		res := ShadowResult{RuleID: rule.ID, Evaluated: len(corpus.Requests)}
		routeConds := routeScopeConditions(rule.Conditions)
		for _, req := range corpus.Requests {
			if len(routeConds) > 0 {
				if covered, err := matchesAll(routeConds, req); err == nil && covered {
					res.RouteCovered++
				}
			}
			ok, err := rule.Matches(req)
			if err != nil {
				return out, fmt.Errorf("rule %s: %w", rule.ID, err)
			}
			if !ok {
				continue
			}
			res.Matched++
			if len(res.Examples) < v.maxExamples() {
				res.Examples = append(res.Examples, req.Describe())
				res.MatchedRequests = append(res.MatchedRequests, req)
			}
		}
		verdict := Verdict{Rule: rule, Result: res, Passed: true}
		switch {
		case res.Matched > 0:
			verdict.Passed = false
			verdict.Reason = fmt.Sprintf("%d of %d normal request(s) would be blocked, e.g. %s", res.Matched, res.Evaluated, res.Examples[0])
		case v.MinRouteSamples > 0 && len(routeConds) > 0 && res.RouteCovered < v.MinRouteSamples:
			verdict.Passed = false
			verdict.Reason = fmt.Sprintf("insufficient route coverage: only %d of %d normal request(s) exercised this route (need at least %d)", res.RouteCovered, res.Evaluated, v.MinRouteSamples)
		case v.HealthCheck != nil:
			if err := v.HealthCheck(ctx); err != nil {
				verdict.Passed = false
				verdict.Reason = "service health check failed: " + err.Error()
			}
		}
		if verdict.Passed {
			verdict.Reason = fmt.Sprintf("0 false blocks across %d normal request(s) (%d on route)", res.Evaluated, res.RouteCovered)
		}
		out = append(out, verdict)
	}
	return out, nil
}

func routeScopeConditions(conds []Condition) []Condition {
	var out []Condition
	for _, c := range conds {
		if c.Field == FieldPath || c.Field == FieldMethod {
			// Skip payload-carrying path conditions (OpContains on path traversal).
			if c.Field == FieldPath && c.Op == OpContains {
				continue
			}
			out = append(out, c)
		}
	}
	return out
}

func matchesAll(conds []Condition, req Request) (bool, error) {
	for _, c := range conds {
		ok, err := matchCondition(c, req)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}
