// Package virtualpatch turns confirmed exploitation traffic into minimal WAF
// virtual patches and proves, in shadow mode, that they do not break normal
// traffic before they are allowed to block.
//
// The loop follows the adaptive-defence design described by the Cairn author
// in "Defending Against Cairn and ARTEX": an attack engine keeps probing the
// protected application, a synthesiser turns each real bypass into a narrow
// rule, a shadow replay over normal traffic gates activation on zero false
// blocks, and the rule set is re-probed until nothing gets through.
//
// Three properties are deliberate and load-bearing:
//
//   - Rules are derived only from request-side signatures that were actually
//     observed. A sample without a usable signature is skipped, never guessed
//     at: a virtual patch that invents a pattern is a false positive waiting to
//     happen, and business-logic findings (IDOR, auth bypass) have no
//     request-side signature at all.
//   - Nothing is activated until the shadow gate passes. The gate is zero false
//     blocks over the normal-traffic corpus plus an optional service health
//     probe.
//   - Rule identity is a content fingerprint, so the same proposal arriving
//     from two rounds or two sources never forks the rule set.
package virtualpatch

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Status is the lifecycle of a rule. Only StatusActive rules block.
type Status string

const (
	StatusDraft      Status = "draft"
	StatusShadow     Status = "shadow"
	StatusActive     Status = "active"
	StatusRejected   Status = "rejected"
	StatusSuperseded Status = "superseded"
)

// Condition fields. "arg:<name>" and "header:<name>" address one request
// argument or header; argument names are matched case-sensitively, as WAF
// engines do.
const (
	FieldMethod = "method"
	FieldPath   = "path"
	FieldQuery  = "query"
	FieldBody   = "body"
	FieldURI    = "uri"

	ArgPrefix    = "arg:"
	HeaderPrefix = "header:"
	CookiePrefix = "cookie:"
)

// Condition transforms applied before matching (aligned with ModSecurity).
const (
	TransformURLDecode     = "urlDecode"
	TransformNormalizePath = "normalizePath"
)

// Condition operators.
const (
	OpEquals   = "equals"
	OpPrefix   = "prefix"
	OpSuffix   = "suffix"
	OpContains = "contains"
	OpRegex    = "regex"
	OpExists   = "exists"
)

// Rule actions.
const (
	ActionBlock = "block"
	ActionLog   = "log"
)

// Condition is one conjunctive clause of a rule: every condition must match.
type Condition struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value,omitempty"`
	// CaseSensitive matches the value case-sensitively. Payload markers default
	// to case-insensitive because an attacker varies case for free.
	CaseSensitive bool `json:"case_sensitive,omitempty"`
	// Transforms lists optional canonicalization steps applied before comparison
	// (e.g. "urlDecode", "normalizePath") so Go matching and ModSecurity stay aligned.
	Transforms []string `json:"transforms,omitempty"`
}

// Rule is a virtual patch: a narrow description of the request shape that
// carried a confirmed bypass, plus its lifecycle state.
type Rule struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	VulnClass  string      `json:"vuln_class"`
	Source     string      `json:"source,omitempty"`
	FindingID  int64       `json:"finding_id,omitempty"`
	Conditions []Condition `json:"conditions"`
	Action     string      `json:"action"`
	Status     Status      `json:"status"`
	Round      int         `json:"round"`
	Note       string      `json:"note,omitempty"`
	CreatedAt  time.Time   `json:"created_at"`
	ExpiresAt  *time.Time  `json:"expires_at,omitempty"`
}

// IsExpired reports whether the rule has passed its optional TTL.
func (r Rule) IsExpired(now time.Time) bool {
	return r.ExpiresAt != nil && !r.ExpiresAt.IsZero() && now.After(*r.ExpiresAt)
}

// Validate reports whether the rule is structurally usable. It never touches
// the network or the corpus.
func (r Rule) Validate() error {
	if len(r.Conditions) == 0 {
		return errors.New("rule needs at least one condition")
	}
	for i, c := range r.Conditions {
		if err := c.validate(); err != nil {
			return fmt.Errorf("conditions[%d]: %w", i, err)
		}
	}
	switch r.Action {
	case ActionBlock, ActionLog:
	default:
		return fmt.Errorf("unknown action %q", r.Action)
	}
	return nil
}

func (c Condition) validate() error {
	field := strings.TrimSpace(c.Field)
	if field == "" {
		return errors.New("field is required")
	}
	switch {
	case field == FieldMethod, field == FieldPath, field == FieldQuery, field == FieldBody, field == FieldURI:
	case strings.HasPrefix(field, ArgPrefix) && len(field) > len(ArgPrefix):
	case strings.HasPrefix(field, HeaderPrefix) && len(field) > len(HeaderPrefix):
	case strings.HasPrefix(field, CookiePrefix) && len(field) > len(CookiePrefix):
	default:
		return fmt.Errorf("unknown field %q", c.Field)
	}
	for _, tr := range c.Transforms {
		switch tr {
		case TransformURLDecode, TransformNormalizePath:
		default:
			return fmt.Errorf("unknown transform %q on %q", tr, c.Field)
		}
	}
	switch c.Op {
	case OpEquals, OpPrefix, OpSuffix, OpContains, OpRegex:
		if c.Value == "" {
			return fmt.Errorf("operator %q on %q requires a value", c.Op, c.Field)
		}
	case OpExists:
	default:
		return fmt.Errorf("unknown operator %q", c.Op)
	}
	if c.Op == OpRegex {
		if _, err := regexp.Compile(c.Value); err != nil {
			return fmt.Errorf("regex on %q does not compile: %w", c.Field, err)
		}
	}
	return nil
}

// Fingerprint is the rule's content identity: sha256 over the vulnerability
// class, the action and the conditions in declared order, NUL-separated so two
// fields can never collide. Two proposals that describe the same patch produce
// the same fingerprint regardless of which round or source produced them.
func (r Rule) Fingerprint() string {
	h := sha256.New()
	write := func(s string) {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	write(r.VulnClass)
	write(r.Action)
	for _, c := range r.Conditions {
		write(c.Field)
		write(c.Op)
		write(c.Value)
		if c.CaseSensitive {
			write("cs")
		} else {
			write("ci")
		}
		for _, tr := range c.Transforms {
			write("t:" + tr)
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// Request is the minimal request view the matcher needs. Headers are folded
// into a map for JSON ergonomics; HeaderValues optionally preserves all values
// of repeated headers (used by Gate so multi-header requests cannot slip past).
type Request struct {
	Method       string              `json:"method"`
	URL          string              `json:"url"`
	Headers      map[string]string   `json:"headers,omitempty"`
	HeaderValues map[string][]string `json:"header_values,omitempty"`
	Body         string              `json:"body,omitempty"`
}

// Response is the minimal response view recorded with a bypass sample.
type Response struct {
	Status  int               `json:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// Header returns a header value, matched case-insensitively.
func (r Request) Header(name string) string {
	lower := strings.ToLower(name)
	if r.HeaderValues != nil {
		if vs, ok := r.HeaderValues[name]; ok && len(vs) > 0 {
			return vs[0]
		}
		for k, vs := range r.HeaderValues {
			if strings.ToLower(k) == lower && len(vs) > 0 {
				return vs[0]
			}
		}
	}
	if r.Headers == nil {
		return ""
	}
	if v, ok := r.Headers[name]; ok {
		return v
	}
	for k, v := range r.Headers {
		if strings.ToLower(k) == lower {
			return v
		}
	}
	return ""
}

// Path is the URL path, without scheme, authority or query.
func (r Request) Path() string {
	raw := strings.TrimSpace(r.URL)
	if raw == "" {
		return ""
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		if j := strings.Index(rest, "/"); j >= 0 {
			return rest[j:]
		}
		return "/"
	}
	return raw
}

// Query is the raw query string, without the leading "?".
func (r Request) Query() string {
	raw := strings.TrimSpace(r.URL)
	if i := strings.Index(raw, "#"); i >= 0 {
		raw = raw[:i]
	}
	i := strings.Index(raw, "?")
	if i < 0 {
		return ""
	}
	return raw[i+1:]
}

// Describe renders a request for shadow-mode examples and reports.
func (r Request) Describe() string {
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if method == "" {
		method = "?"
	}
	u := r.Path()
	if q := r.Query(); q != "" {
		u += "?" + q
	}
	if len(r.Body) > 64 {
		return fmt.Sprintf("%s %s (body %d bytes)", method, u, len(r.Body))
	}
	if r.Body != "" {
		return fmt.Sprintf("%s %s (body %q)", method, u, r.Body)
	}
	return fmt.Sprintf("%s %s", method, u)
}
