package findingpatch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/virtualpatch"
)

// Verdicts, in the vocabulary of ARTEX's retester agent (agent.RetesterDefaultPrompt).
const (
	VerdictReproduced   = "reproduced"
	VerdictFixed        = "fixed"
	VerdictInconclusive = "inconclusive"
)

// RetestResult is one finding's machine retest, shaped like the arguments of
// record_finding_retest_result: a verdict, a summary, Markdown evidence and the
// negative control the verdict rests on.
type RetestResult struct {
	FindingID int64  `json:"finding_id"`
	VulnClass string `json:"vuln_class,omitempty"`
	Verdict   string `json:"verdict"`
	Summary   string `json:"summary"`
	Evidence  string `json:"evidence"`
	// NegativeControl is the benign request that still works (or the reason
	// there is none). It is required for a reproduced or fixed verdict.
	NegativeControl string `json:"negative_control,omitempty"`

	Samples         int `json:"samples"`
	Bypasses        int `json:"bypasses"`
	Blocked         int `json:"blocked"`
	Unconfirmed     int `json:"unconfirmed"`
	SampleErrors    int `json:"sample_errors"`
	Controls        int `json:"controls"`
	ControlsBlocked int `json:"controls_blocked"`
	ControlErrors   int `json:"control_errors"`
}

// Retester replays a finding's own recorded traffic through an enforcement
// point and reports what happened, per finding.
type Retester struct {
	Source  *Source
	BaseURL string
	Client  *http.Client
	// Detect decides whether a replayed proof request still got through.
	// Defaults to virtualpatch.DefaultBypassDetector.
	Detect virtualpatch.BypassDetector
	// Headers are added to every replayed request (an operator's auth header).
	Headers map[string]string
	MaxBody int
}

type control struct {
	id  string
	req virtualpatch.Request
}

// Retest replays the proof traffic of each finding and, separately, its
// baseline traffic as the negative control.
//
// The verdict bar is the retester agent's, not a looser one:
//
//   - reproduced — at least one recorded proof request still got through;
//   - fixed — every proof request was refused by the enforcement point, at
//     least one baseline request was replayed, and none of them was refused;
//   - inconclusive — anything else: a request that could not be sent, a proof
//     request that was neither refused nor confirmed, or a patch that also
//     blocks normal traffic. "No response" is never read as "fixed".
func (r *Retester) Retest(ctx context.Context, findingIDs ...int64) ([]RetestResult, error) {
	if r == nil || r.Source == nil {
		return nil, errors.New("findingpatch: retester needs a source")
	}
	if strings.TrimSpace(r.BaseURL) == "" {
		return nil, errors.New("findingpatch: retester needs the enforcement point base URL")
	}
	out := make([]RetestResult, 0, len(findingIDs))
	for _, id := range findingIDs {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		res, err := r.retestOne(ctx, id)
		if err != nil {
			return out, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *Retester) retestOne(ctx context.Context, id int64) (RetestResult, error) {
	res := RetestResult{FindingID: id}
	finding, err := r.Source.Findings.GetFinding(id)
	if err != nil {
		return res, fmt.Errorf("read finding %d: %w", id, err)
	}
	if finding == nil {
		return res, fmt.Errorf("finding %d does not exist", id)
	}
	res.VulnClass = strings.TrimSpace(finding.VulnClass)

	samples, skipped, err := r.Source.Samples(ctx, id)
	if err != nil {
		return res, err
	}
	res.Samples = len(samples)
	if len(samples) == 0 {
		res.Verdict = VerdictInconclusive
		res.Summary = "no proof traffic is bound to this finding, so there is nothing to replay"
		res.Evidence = evidenceHead(res) + skippedSection(skipped) +
			"\n**What blocked the verification.** The finding has no binding with role proof or verification.\n"
		return res, nil
	}

	proofs, err := (&virtualpatch.ReplayAttacker{
		BaseURL: r.BaseURL, Samples: samples, Client: r.Client,
		Detect: r.Detect, Headers: r.Headers, MaxBody: r.MaxBody, KeepGoing: true,
	}).Replay(ctx)
	if err != nil {
		return res, err
	}
	for _, o := range proofs {
		switch {
		case o.Err != nil:
			res.SampleErrors++
		case refusedByGate(o):
			res.Blocked++
		case o.Bypassed:
			res.Bypasses++
		default:
			// Answered, but neither refused by the enforcement point nor
			// confirmed to still work (a marker detector's "no marker"). This
			// run cannot say why, so it is not evidence of a fix.
			res.Unconfirmed++
		}
	}

	controls, problems, err := r.Source.controls(ctx, id)
	if err != nil {
		return res, err
	}
	res.Controls = len(controls)
	var controlOutcomes []virtualpatch.Outcome
	if len(controls) > 0 {
		seeds := make([]virtualpatch.Sample, 0, len(controls))
		for _, c := range controls {
			seeds = append(seeds, virtualpatch.Sample{ID: c.id, Request: c.req})
		}
		// The control asks one question only — did the enforcement point
		// refuse a normal request — so it always uses the gate detector, never
		// the proof detector (a marker detector would call a refusal a bypass).
		controlOutcomes, err = (&virtualpatch.ReplayAttacker{
			BaseURL: r.BaseURL, Samples: seeds, Client: r.Client,
			Detect: virtualpatch.DefaultBypassDetector, Headers: r.Headers, MaxBody: r.MaxBody, KeepGoing: true,
		}).Replay(ctx)
		if err != nil {
			return res, err
		}
		for _, o := range controlOutcomes {
			switch {
			case o.Err != nil:
				res.ControlErrors++
			case refusedByGate(o):
				res.ControlsBlocked++
			}
		}
	}

	res.Verdict, res.Summary = verdictFor(res)
	res.NegativeControl = negativeControl(controlOutcomes)
	res.Evidence = renderEvidence(res, proofs, controlOutcomes, problems, skipped)
	return res, nil
}

func verdictFor(res RetestResult) (string, string) {
	switch {
	case res.SampleErrors > 0:
		return VerdictInconclusive, fmt.Sprintf("%d of %d proof request(s) could not be sent, so the finding's current state is unknown", res.SampleErrors, res.Samples)
	case res.Bypasses > 0:
		summary := fmt.Sprintf("%d of %d recorded proof request(s) still got through the enforcement point", res.Bypasses, res.Samples)
		if res.ControlsBlocked > 0 {
			summary += fmt.Sprintf("; the rule set also refused %d normal control request(s)", res.ControlsBlocked)
		}
		return VerdictReproduced, summary
	case res.Unconfirmed > 0:
		return VerdictInconclusive, fmt.Sprintf("%d of %d proof request(s) were answered without reproducing and without being refused by the enforcement point: this run cannot attribute the change", res.Unconfirmed, res.Samples)
	case res.Controls == 0:
		return VerdictInconclusive, "every proof request was refused, but no baseline traffic is bound to this finding, so there is no negative control proving the route still works"
	case res.ControlErrors > 0 || res.ControlsBlocked > 0:
		return VerdictInconclusive, fmt.Sprintf("every proof request was refused, but the negative control is not clean (%d refused, %d unsendable): the patch itself may be what broke the route", res.ControlsBlocked, res.ControlErrors)
	default:
		return VerdictFixed, fmt.Sprintf("all %d recorded proof request(s) were refused and %d baseline request(s) still passed", res.Samples, res.Controls)
	}
}

// refusedByGate reports whether the enforcement point itself refused the
// request. A target that answers 403 on its own is not a refusal, and an
// unanswered request is not one either.
func refusedByGate(o virtualpatch.Outcome) bool {
	return o.Err == nil && o.Status == http.StatusForbidden && o.Headers[virtualpatch.GateBlockedHeader] != ""
}

// controls collects the baseline requests of one finding. A binding that cannot
// be replayed is reported as a problem instead of failing the retest: it makes
// the verdict inconclusive, which is a result, not an error.
func (s *Source) controls(ctx context.Context, findingID int64) ([]control, []string, error) {
	var out []control
	var problems []string
	err := s.eachBinding(ctx, []int64{findingID}, s.corpusRoles(), func(_ *db.DBFinding, b db.FindingTrafficBinding) error {
		req, _, err := s.request(b.Snapshot)
		if err != nil {
			problems = append(problems, fmt.Sprintf("baseline binding %s: %v", b.SnapshotID, err))
			return nil
		}
		out = append(out, control{id: b.SnapshotID, req: req})
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return out, problems, nil
}

func negativeControl(outcomes []virtualpatch.Outcome) string {
	for _, o := range outcomes {
		if o.Err != nil {
			continue
		}
		return fmt.Sprintf("%s → HTTP %d, %d byte(s) of body", o.Sample.Request.Describe(), o.Status, len(o.Body))
	}
	return ""
}

func evidenceHead(res RetestResult) string {
	class := res.VulnClass
	if class == "" {
		class = "unclassified"
	}
	return fmt.Sprintf("### Machine retest of finding #%d (%s) — verdict: %s\n", res.FindingID, class, res.Verdict)
}

func skippedSection(skipped []virtualpatch.Skip) string {
	if len(skipped) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n**Bindings that could not be replayed.**\n\n")
	for _, s := range skipped {
		fmt.Fprintf(&b, "- `%s`: %s\n", s.SampleID, s.Reason)
	}
	return b.String()
}

func renderEvidence(res RetestResult, proofs, controls []virtualpatch.Outcome, problems []string, skipped []virtualpatch.Skip) string {
	var b strings.Builder
	b.WriteString(evidenceHead(res))
	fmt.Fprintf(&b, "\n**Steps.** Replayed the %d proof/verification request(s) bound to this finding through the enforcement point, then replayed %d baseline request(s) as the negative control. Request path, query and body are the recorded bytes; no payload was re-encoded or re-generated.\n", res.Samples, res.Controls)

	b.WriteString("\n**Observations.**\n\n| binding | request | result |\n|---|---|---|\n")
	for _, o := range proofs {
		fmt.Fprintf(&b, "| `%s` | %s | %s |\n", o.Sample.ID, escapeCell(o.Sample.Request.Describe()), describeOutcome(o))
	}

	if len(controls) > 0 {
		b.WriteString("\n**Negative control.**\n\n| binding | request | result |\n|---|---|---|\n")
		for _, o := range controls {
			fmt.Fprintf(&b, "| `%s` | %s | %s |\n", o.Sample.ID, escapeCell(o.Sample.Request.Describe()), describeOutcome(o))
		}
	} else {
		b.WriteString("\n**Negative control.** None: the finding has no baseline binding, so this run cannot show that the route still serves normal traffic.\n")
	}

	b.WriteString(skippedSection(skipped))
	if len(problems) > 0 {
		b.WriteString("\n**Control bindings that could not be replayed.**\n\n")
		for _, p := range problems {
			fmt.Fprintf(&b, "- %s\n", p)
		}
	}

	fmt.Fprintf(&b, "\n**Basis for the verdict.** %s\n", res.Summary)
	b.WriteString("\n**What this run does not prove.** It replays recorded requests only: it does not re-establish a login state, does not re-run the original tool chain, and does not look for a variant the recorded traffic does not contain. A refused request proves the enforcement point refused it, not that the underlying defect is gone.\n")
	return b.String()
}

func describeOutcome(o virtualpatch.Outcome) string {
	if o.Err != nil {
		return "not sent: " + escapeCell(o.Err.Error())
	}
	if rule := o.Headers[virtualpatch.GateBlockedHeader]; rule != "" {
		return fmt.Sprintf("refused by rule `%s` (HTTP %d)", rule, o.Status)
	}
	if o.Bypassed {
		return fmt.Sprintf("answered, still gets through (HTTP %d, %d byte(s))", o.Status, len(o.Body))
	}
	return fmt.Sprintf("answered, no longer reproduces (HTTP %d, %d byte(s))", o.Status, len(o.Body))
}

func escapeCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.ReplaceAll(s, "\n", " ")
}

// Report renders a set of results as one Markdown document, ready to be filed
// as retest evidence or pasted into a retest session.
func Report(results []RetestResult) string {
	var b strings.Builder
	b.WriteString("# Virtual-patch retest\n")
	for _, r := range results {
		b.WriteString("\n")
		b.WriteString(r.Evidence)
	}
	return b.String()
}
