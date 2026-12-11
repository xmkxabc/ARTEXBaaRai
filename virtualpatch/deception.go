package virtualpatch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DecoyRoute is one offline-generated inline deception endpoint served
// deterministically at sub-millisecond latency (zero online LLM inference,
// eliminating latency fingerprints).
type DecoyRoute struct {
	Path        string            `json:"path"`
	Status      int               `json:"status,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Body        string            `json:"body"`
}

// DecoyBundle is the offline-generated deception policy loaded into Gate.
type DecoyBundle struct {
	Version string       `json:"version,omitempty"`
	Routes  []DecoyRoute `json:"routes"`
	// CanaryHTML is an optional invisible HTML snippet (e.g. a hidden link to
	// one of Routes) injected into non-cacheable HTML responses for
	// non-allowlisted clients.
	CanaryHTML string `json:"canary_html,omitempty"`
	// AllowlistUserAgents lists substrings (case-insensitive) of benign bots
	// or probes (e.g. "Googlebot", "Bingbot", "kube-probe") that must never
	// receive injected canary links or be trapped.
	AllowlistUserAgents []string `json:"allowlist_user_agents,omitempty"`
}

// DecoyEvent is emitted whenever a client touches an inline decoy route,
// producing a near-zero-false-positive behavioral telemetry signal.
type DecoyEvent struct {
	Timestamp time.Time `json:"timestamp"`
	RemoteIP  string    `json:"remote_ip"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Query     string    `json:"query,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
}

// Deception implements Layer 1 (Inline Deception Defense) inside Gate:
// deterministic O(1) decoy serving backed by an offline-generated DecoyBundle.
type Deception struct {
	mu           sync.RWMutex
	routes       map[string]DecoyRoute
	canaryHTML   string
	allowlistUAs []string
	hits         atomic.Int64
	onHit        func(DecoyEvent)
	now          func() time.Time
}

// NewDeception compiles a DecoyBundle into an O(1) lookup table.
func NewDeception(bundle DecoyBundle) (*Deception, error) {
	d := &Deception{
		routes:       make(map[string]DecoyRoute, len(bundle.Routes)),
		canaryHTML:   bundle.CanaryHTML,
		allowlistUAs: make([]string, 0, len(bundle.AllowlistUserAgents)),
	}
	for _, ua := range bundle.AllowlistUserAgents {
		if s := strings.ToLower(strings.TrimSpace(ua)); s != "" {
			d.allowlistUAs = append(d.allowlistUAs, s)
		}
	}
	for i, r := range bundle.Routes {
		p := normalizePath(strings.TrimSpace(r.Path))
		if p == "" || !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("decoy route[%d]: path must start with '/': %q", i, r.Path)
		}
		if r.Status == 0 {
			r.Status = http.StatusOK
		}
		if r.ContentType == "" {
			r.ContentType = "text/html; charset=utf-8"
		}
		r.Path = p
		d.routes[p] = r
	}
	return d, nil
}

// LoadDecoyBundle reads a JSON DecoyBundle from disk and compiles it.
func LoadDecoyBundle(path string) (*Deception, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var bundle DecoyBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, fmt.Errorf("parse decoy bundle %s: %w", path, err)
	}
	return NewDeception(bundle)
}

// OnHit registers a telemetry callback invoked on every decoy route hit.
func (d *Deception) OnHit(fn func(DecoyEvent)) {
	d.mu.Lock()
	d.onHit = fn
	d.mu.Unlock()
}

// Hits returns the total number of decoy route hits observed.
func (d *Deception) Hits() int64 { return d.hits.Load() }

func (d *Deception) isAllowlisted(ua string) bool {
	if ua == "" {
		return false
	}
	lower := strings.ToLower(ua)
	d.mu.RLock()
	list := d.allowlistUAs
	d.mu.RUnlock()
	for _, pat := range list {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// ServeDecoy checks if the incoming request matches an offline-generated decoy
// route. If so, it writes the deterministic response, emits a telemetry event,
// and returns true.
func (d *Deception) ServeDecoy(w http.ResponseWriter, r *http.Request) bool {
	if d == nil || r == nil || r.URL == nil {
		return false
	}
	if d.isAllowlisted(r.UserAgent()) {
		return false
	}
	p := normalizePath(r.URL.Path)
	d.mu.RLock()
	route, ok := d.routes[p]
	onHit := d.onHit
	nowFn := d.now
	d.mu.RUnlock()
	if !ok {
		return false
	}
	d.hits.Add(1)
	if onHit != nil {
		ts := time.Now()
		if nowFn != nil {
			ts = nowFn()
		}
		onHit(DecoyEvent{
			Timestamp: ts,
			RemoteIP:  r.RemoteAddr,
			Method:    r.Method,
			Path:      p,
			Query:     r.URL.RawQuery,
			UserAgent: r.UserAgent(),
		})
	}
	for k, v := range route.Headers {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", route.ContentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(route.Status)
	_, _ = io.WriteString(w, route.Body)
	return true
}

// InjectCanary embeds CanaryHTML before </body> on non-cacheable HTML responses
// when the client is not on the allowlist. Responses carrying Content-Encoding
// or Cache-Control: public are left untouched to prevent CDN cache pollution.
func (d *Deception) InjectCanary(resp *http.Response) {
	if d == nil || resp == nil || resp.Body == nil {
		return
	}
	d.mu.RLock()
	canary := d.canaryHTML
	d.mu.RUnlock()
	if canary == "" {
		return
	}
	if resp.Request != nil && d.isAllowlisted(resp.Request.UserAgent()) {
		return
	}
	if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		return
	}
	if resp.Header.Get("Content-Encoding") != "" {
		return
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Cache-Control")), "public") {
		return
	}
	// Cap body inspection to 1 MiB to keep inline latency bounded.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	_ = resp.Body.Close()
	if err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return
	}
	if len(raw) > 1<<20 {
		// Response exceeded cap; restore untouched.
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return
	}
	lower := bytes.ToLower(raw)
	idx := bytes.LastIndex(lower, []byte("</body>"))
	if idx < 0 {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		return
	}
	var out bytes.Buffer
	out.Grow(len(raw) + len(canary))
	out.Write(raw[:idx])
	out.WriteString(canary)
	out.Write(raw[idx:])
	updated := out.Bytes()
	resp.Body = io.NopCloser(bytes.NewReader(updated))
	resp.ContentLength = int64(len(updated))
	resp.Header.Set("Content-Length", strconv.Itoa(len(updated)))
}
