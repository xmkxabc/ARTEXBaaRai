package virtualpatch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// BypassDetector decides whether a replayed request still got through. It
// receives the original sample, the live response and its body.
type BypassDetector func(sample Sample, resp *http.Response, body string) bool

// DefaultBypassDetector treats only the gate's own refusal as a block, so a
// target that answers 403 on its own still counts as a bypass. Supply a
// detector for an external WAF or for a target-specific success marker.
func DefaultBypassDetector(_ Sample, resp *http.Response, _ string) bool {
	return !(resp.StatusCode == http.StatusForbidden && resp.Header.Get(GateBlockedHeader) != "")
}

// MarkerBypassDetector reports a bypass when the body contains marker, which is
// how a target-specific success condition (a leaked row, a shell banner) is
// expressed.
func MarkerBypassDetector(marker string) BypassDetector {
	return func(_ Sample, _ *http.Response, body string) bool {
		return marker != "" && strings.Contains(body, marker)
	}
}

// ReplayAttacker is the loop's attacker: it re-sends recorded bypass requests
// through the enforcement point and returns the ones that still succeed. Every
// round re-sends the same seeds, so round 1 is the baseline and later rounds are
// the retest that decides convergence.
//
// The request path and query are replayed byte-for-byte from the sample (no URL
// re-encoding), because an exploit that survives only in its encoded form is
// exactly the case a virtual patch has to cover.
type ReplayAttacker struct {
	// BaseURL is the enforcement point (the gate), not the target.
	BaseURL string
	// Samples are the recorded bypasses to replay.
	Samples []Sample
	Client  *http.Client
	Detect  BypassDetector
	// Headers are added to every replayed request (an operator's auth header,
	// for example).
	Headers map[string]string
	// MaxBody caps how much of a response body is read. Defaults to 1 MiB.
	MaxBody int
	// KeepGoing keeps replaying after a request could not be sent, so the
	// caller sees every outcome instead of the first failure. Probe leaves it
	// off: a round that cannot reach the enforcement point is a failed round,
	// not a partial result.
	KeepGoing bool
}

// Outcome is what one replayed sample met at the enforcement point. It exists
// because a retest has to report on every sample — blocked, still bypassing and
// unsendable alike — while the loop only cares about the bypasses.
type Outcome struct {
	Sample   Sample
	Status   int
	Headers  map[string]string
	Body     string
	Bypassed bool
	// Err is set when the request could not be sent or built. A sample with an
	// Err never counts as blocked or as a bypass: nothing was observed.
	Err error
}

// Replay sends every sample through the enforcement point and reports what
// happened to each one, in sample order. A send failure is recorded on its
// outcome (and stops the run unless KeepGoing is set) rather than being folded
// into the result: "could not be verified" and "no longer reproduces" must stay
// distinguishable.
func (a *ReplayAttacker) Replay(ctx context.Context) ([]Outcome, error) {
	if strings.TrimSpace(a.BaseURL) == "" {
		return nil, errors.New("replay attacker needs the enforcement point base URL")
	}
	client := a.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	detect := a.Detect
	if detect == nil {
		detect = DefaultBypassDetector
	}
	maxBody := a.MaxBody
	if maxBody <= 0 {
		maxBody = 1 << 20
	}
	var out []Outcome
	for _, s := range a.Samples {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		req, err := a.buildRequest(ctx, s)
		if err != nil {
			out = append(out, Outcome{Sample: s, Err: fmt.Errorf("replay %s: %w", s.ID, err)})
			if !a.KeepGoing {
				return out, out[len(out)-1].Err
			}
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			out = append(out, Outcome{Sample: s, Err: fmt.Errorf("replay %s: %w", s.ID, err)})
			if !a.KeepGoing {
				return out, out[len(out)-1].Err
			}
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, int64(maxBody)))
		resp.Body.Close()
		out = append(out, Outcome{
			Sample:   s,
			Status:   resp.StatusCode,
			Headers:  flattenHeaders(resp.Header),
			Body:     string(body),
			Bypassed: detect(s, resp, string(body)),
		})
	}
	return out, nil
}

// Probe implements Attacker: it replays every sample and returns the ones that
// still got through, each carrying the live response. A sample that could not
// be sent fails the round, as it always did.
func (a *ReplayAttacker) Probe(ctx context.Context, _ int) ([]Sample, error) {
	outcomes, err := a.Replay(ctx)
	var out []Sample
	for _, o := range outcomes {
		if o.Err != nil {
			return out, o.Err
		}
		if !o.Bypassed {
			continue
		}
		live := o.Sample
		live.Response = Response{Status: o.Status, Headers: o.Headers, Body: o.Body}
		out = append(out, live)
	}
	return out, err
}

func (a *ReplayAttacker) buildRequest(ctx context.Context, s Sample) (*http.Request, error) {
	target := strings.TrimSuffix(strings.TrimSpace(a.BaseURL), "/") + rawPathQuery(s.Request.URL)
	method := strings.ToUpper(strings.TrimSpace(s.Request.Method))
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(s.Request.Body))
	if err != nil {
		return nil, err
	}
	for k, v := range s.Request.Headers {
		switch strings.ToLower(k) {
		case "host", "content-length", "connection":
			continue
		}
		req.Header.Set(k, v)
	}
	for k, v := range a.Headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

// rawPathQuery returns the path and query of a URL string without decoding or
// normalising them.
func rawPathQuery(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.Index(s, "://"); i >= 0 {
		rest := s[i+3:]
		if j := strings.Index(rest, "/"); j >= 0 {
			return rest[j:]
		}
		return "/"
	}
	if s == "" {
		return "/"
	}
	if !strings.HasPrefix(s, "/") {
		return "/" + s
	}
	return s
}

func flattenHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, v := range h {
		if len(v) > 0 {
			out[k] = v[0]
		}
	}
	return out
}
