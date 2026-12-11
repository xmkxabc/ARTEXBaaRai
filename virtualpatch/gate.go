package virtualpatch

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// GateBlockedHeader marks a response the gate refused, and carries the rule id
// that refused it. ReplayAttacker uses it to tell an enforcement block from a
// target that answered.
const GateBlockedHeader = "X-Virtual-Patch"

// MaxGateBodyBytes caps how much of a request body the gate reads for matching.
// A larger body is still forwarded in full; only the part beyond the cap is
// invisible to body conditions.
const MaxGateBodyBytes = 2 << 20

// Gate is a minimal virtual-patch enforcement point: a reverse proxy in front of
// the protected application that refuses requests matching an active rule and
// forwards everything else untouched. It exists so the loop can be closed and
// measured without an external WAF; the same rules render as a ModSecurity
// fragment for deployments that already have one.
type Gate struct {
	target            *url.URL
	proxy             *httputil.ReverseProxy
	mu                sync.RWMutex
	rules             []Rule
	deception         *Deception
	exposeBlockHeader bool
	now               func() time.Time
	blocked           atomic.Int64
	logged            atomic.Int64
	errored           atomic.Int64
	onBlock           func(Request, Rule)
	onLog             func(Request, Rule)
}

// NewGate builds a gate forwarding to target, which must be an absolute http(s)
// URL.
func NewGate(target string) (*Gate, error) {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("gate target must be an absolute http(s) URL: %q", target)
	}
	g := &Gate{target: u, exposeBlockHeader: true}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = u.Host
			pr.SetXForwarded()
		},
		ModifyResponse: func(resp *http.Response) error {
			g.mu.RLock()
			dec := g.deception
			g.mu.RUnlock()
			if dec != nil {
				dec.InjectCanary(resp)
			}
			return nil
		},
	}
	return g, nil
}

// SetExposeBlockHeader controls whether refused responses include the
// X-Virtual-Patch rule-ID header and JSON rule fingerprint. Keep enabled during
// closed-loop self-testing (ReplayAttacker depends on it) and disable in
// production -serve mode to avoid disclosing rule IDs to external callers.
func (g *Gate) SetExposeBlockHeader(expose bool) {
	g.mu.Lock()
	g.exposeBlockHeader = expose
	g.mu.Unlock()
}

// SetDeception attaches or replaces the Layer 1 inline deception handler.
func (g *Gate) SetDeception(d *Deception) {
	g.mu.Lock()
	g.deception = d
	g.mu.Unlock()
}

// OnBlock registers a callback for every refused request.
func (g *Gate) OnBlock(fn func(Request, Rule)) { g.onBlock = fn }

// OnLog registers a callback for every log-only (ActionLog) rule match.
func (g *Gate) OnLog(fn func(Request, Rule)) { g.onLog = fn }

func (g *Gate) currentTime() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

// SetRules replaces the active rule set. It is the hot-reload path.
func (g *Gate) SetRules(rules []Rule) {
	cp := make([]Rule, len(rules))
	copy(cp, rules)
	g.mu.Lock()
	g.rules = cp
	g.mu.Unlock()
}

// Rules returns a copy of the active rule set.
func (g *Gate) Rules() []Rule {
	g.mu.RLock()
	defer g.mu.RUnlock()
	cp := make([]Rule, len(g.rules))
	copy(cp, g.rules)
	return cp
}

// Blocked counts refused requests; Logged counts ActionLog matches; Errors
// counts rule evaluations that failed.
func (g *Gate) Blocked() int64 { return g.blocked.Load() }
func (g *Gate) Logged() int64  { return g.logged.Load() }

// Errors counts rule evaluations that could not be completed. A rule that
// cannot be evaluated is skipped rather than applied: a broken rule must not
// become an outage.
func (g *Gate) Errors() int64 { return g.errored.Load() }

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Layer 1 (Inline Deception Defense): deterministic sub-millisecond decoy
	// routing for offline-generated traps before touching the upstream app.
	g.mu.RLock()
	dec := g.deception
	exposeHeader := g.exposeBlockHeader
	g.mu.RUnlock()
	if dec != nil && dec.ServeDecoy(w, r) {
		return
	}

	view, prefix, err := gateRequestView(r)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	// The body was consumed up to the cap; hand the proxy the prefix plus
	// whatever is left so a large upload is still forwarded in full.
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(prefix), r.Body))
	now := g.currentTime()
	for _, rule := range g.Rules() {
		if rule.IsExpired(now) {
			continue
		}
		ok, err := rule.Matches(view)
		if err != nil {
			g.errored.Add(1)
			continue
		}
		if !ok {
			continue
		}
		if rule.Action == ActionLog {
			g.logged.Add(1)
			if g.onLog != nil {
				g.onLog(view, rule)
			}
			continue
		}
		g.blocked.Add(1)
		if g.onBlock != nil {
			g.onBlock(view, rule)
		}
		if exposeHeader {
			w.Header().Set(GateBlockedHeader, rule.ID)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, "{\"error\":\"blocked by virtual patch\",\"rule\":%q}\n", rule.ID)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "{\"error\":\"forbidden\"}\n")
		return
	}
	g.proxy.ServeHTTP(w, r)
}

// gateRequestView builds the matcher view of an incoming request and returns the
// body prefix it read.
func gateRequestView(r *http.Request) (Request, []byte, error) {
	var prefix []byte
	if r.Body != nil {
		prefix = make([]byte, 0, 4096)
		buf := bytes.NewBuffer(prefix)
		if _, err := io.CopyN(buf, r.Body, MaxGateBodyBytes); err != nil && err != io.EOF {
			return Request{}, nil, err
		}
		prefix = buf.Bytes()
	}
	headers := make(map[string]string, len(r.Header))
	headerVals := make(map[string][]string, len(r.Header))
	for k, v := range r.Header {
		if len(v) > 0 {
			headers[k] = v[0]
			cp := make([]string, len(v))
			copy(cp, v)
			headerVals[k] = cp
		}
	}
	u := *r.URL
	if u.Host == "" {
		u.Host = r.Host
	}
	if u.Scheme == "" {
		u.Scheme = "http"
	}
	return Request{Method: r.Method, URL: u.String(), Headers: headers, HeaderValues: headerVals, Body: string(prefix)}, prefix, nil
}

// GateActivator wires a Gate into the Engine: activation is a hot rule swap,
// deactivation removes the rules by id.
type GateActivator struct{ gate *Gate }

// NewGateActivator returns an Activator backed by the gate.
func NewGateActivator(g *Gate) *GateActivator { return &GateActivator{gate: g} }

// Activate adds rules to the gate's active set.
func (a *GateActivator) Activate(_ context.Context, rules []Rule) error {
	if a == nil || a.gate == nil {
		return fmt.Errorf("gate activator has no gate")
	}
	current := a.gate.Rules()
	seen := make(map[string]bool, len(current))
	for _, r := range current {
		seen[r.ID] = true
	}
	for _, r := range rules {
		if seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		current = append(current, r)
	}
	a.gate.SetRules(current)
	return nil
}

// Deactivate removes rules from the gate's active set.
func (a *GateActivator) Deactivate(_ context.Context, rules []Rule) error {
	if a == nil || a.gate == nil {
		return fmt.Errorf("gate activator has no gate")
	}
	drop := make(map[string]bool, len(rules))
	for _, r := range rules {
		drop[r.ID] = true
	}
	kept := make([]Rule, 0, len(a.gate.Rules()))
	for _, r := range a.gate.Rules() {
		if !drop[r.ID] {
			kept = append(kept, r)
		}
	}
	a.gate.SetRules(kept)
	return nil
}
