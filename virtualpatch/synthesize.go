package virtualpatch

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Sample is one confirmed bypass: the exchange that still succeeded, plus the
// context that explains why it is a finding rather than a normal request.
type Sample struct {
	ID        string   `json:"id"`
	VulnClass string   `json:"vuln_class"`
	FindingID int64    `json:"finding_id,omitempty"`
	IntentID  int64    `json:"intent_id,omitempty"`
	Request   Request  `json:"request"`
	Response  Response `json:"response"`
	Evidence  string   `json:"evidence,omitempty"`
}

// Skip records a sample no rule could be derived from. Skipping is a result,
// not a failure: the loop reports it instead of inventing a pattern.
type Skip struct {
	SampleID string `json:"sample_id"`
	Reason   string `json:"reason"`
}

// Proposal is what a synthesiser returns for one round.
type Proposal struct {
	Rules   []Rule `json:"rules"`
	Skipped []Skip `json:"skipped,omitempty"`
}

// Synthesizer turns bypass samples into candidate rules. Implementations must
// fail closed: when a sample carries no request-side signature, they skip it.
type Synthesizer interface {
	Synthesize(ctx context.Context, samples []Sample, round int) (Proposal, error)
}

// payloadMarkers maps a vulnerability class to request-side signatures that are
// specific enough to gate on. Classes absent from the table (IDOR, auth bypass,
// business logic) have no request-side signature and are skipped by design.
var payloadMarkers = map[string][]string{
	"sqli": {
		"union all select", "union select", "information_schema", "pg_sleep(",
		"waitfor delay", "benchmark(", "sleep(", "' or '", "\" or \"",
		" or 1=1", "1=1--", "'; drop table",
	},
	"xss": {
		"document.cookie", "javascript:", "onerror=", "onload=", "<script",
		"<img src=x", "<svg", "alert(",
	},
	"path_traversal": {
		"/etc/passwd", "c:\\windows", "boot.ini", "..%2f", "%2e%2e", "../", "..\\",
	},
	"rce": {
		"; curl ", "| curl ", "&& curl ", "$(curl", "`curl", "; wget ",
		"| bash", "; sh -c", "python -c", "nc -e",
	},
	"ssrf": {
		"169.254.169.254", "metadata.google.internal", "gopher://", "dict://", "file://",
	},
	"deserialization": {
		"objectinputstream", "aced0005", "__reduce__", "rO0AB",
	},
	"lfi": {
		"php://filter", "php://input", "data://text",
	},
	"ssti": {
		"<%= 7*7 %>", "{{7*7}}", "${7*7}", "#{7*7}",
	},
}

var (
	numericSegment = regexp.MustCompile(`^\d+$`)
	hexSegment     = regexp.MustCompile(`^[0-9a-fA-F-]{16,}$`)
)

// HeuristicSynth derives rules from observed request signatures without calling
// a model, so the loop is deterministic and testable offline. An LLM-backed
// synthesiser can be layered on top through the Synthesizer interface.
type HeuristicSynth struct {
	// MinTokenLen rejects markers too short to be specific (a bare "'" would
	// block half the internet). Defaults to 4.
	MinTokenLen int
	// Now stamps CreatedAt. Defaults to time.Now.
	Now func() time.Time
}

func (h *HeuristicSynth) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *HeuristicSynth) minTokenLen() int {
	if h.MinTokenLen > 0 {
		return h.MinTokenLen
	}
	return 4
}

// Synthesize implements Synthesizer.
func (h *HeuristicSynth) Synthesize(ctx context.Context, samples []Sample, round int) (Proposal, error) {
	var out Proposal
	seen := make(map[string]bool)
	for _, s := range samples {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		rule, reason := h.ruleFor(s, round)
		if reason != "" {
			out.Skipped = append(out.Skipped, Skip{SampleID: s.ID, Reason: reason})
			continue
		}
		fp := rule.Fingerprint()
		if seen[fp] {
			continue
		}
		seen[fp] = true
		rule.ID = fp
		out.Rules = append(out.Rules, rule)
	}
	return out, nil
}

func (h *HeuristicSynth) ruleFor(s Sample, round int) (Rule, string) {
	req := s.Request
	class := strings.ToLower(strings.TrimSpace(s.VulnClass))
	if class == "" {
		class = "unknown"
	}
	tmpl := pathTemplate(req.Path())
	if tmpl == "" {
		return Rule{}, "request has no path: nothing to anchor a rule to"
	}

	cond := []Condition{pathCondition(tmpl)}
	if m := strings.ToUpper(strings.TrimSpace(req.Method)); m != "" {
		cond = append(cond, Condition{Field: FieldMethod, Op: OpEquals, Value: m, CaseSensitive: true})
	}

	// Preferred shape: one named argument, header, or cookie carrying a known payload marker.
	argName, marker := h.bestArgMarker(req, class)
	switch {
	case argName != "":
		cond = append(cond, Condition{Field: ArgPrefix + argName, Op: OpContains, Value: marker})
	default:
		if hdrName, hdrMarker := h.bestHeaderMarker(req, class); hdrName != "" {
			cond = append(cond, Condition{Field: HeaderPrefix + hdrName, Op: OpContains, Value: hdrMarker})
		} else if ckName, ckMarker := h.bestCookieMarker(req, class); ckName != "" {
			cond = append(cond, Condition{Field: CookiePrefix + ckName, Op: OpContains, Value: ckMarker})
		} else if bm := h.bodyMarker(req, class); bm != "" {
			cond = append(cond, Condition{Field: FieldBody, Op: OpContains, Value: bm})
		} else if pm := h.pathMarker(req, class); pm != "" {
			// A traversal carried in the path itself: the template condition above
			// already narrows the route, this narrows the payload.
			cond = append(cond, Condition{Field: FieldPath, Op: OpContains, Value: pm})
		} else {
			return Rule{}, fmt.Sprintf("no request-side signature for class %q: virtual patches need an observed payload marker (business-logic findings are out of scope)", class)
		}
	}

	rule := Rule{
		Name:       fmt.Sprintf("%s on %s", class, tmpl),
		VulnClass:  class,
		Source:     s.ID,
		FindingID:  s.FindingID,
		Conditions: cond,
		Action:     ActionBlock,
		Status:     StatusDraft,
		Round:      round,
		CreatedAt:  h.now(),
	}
	if err := rule.Validate(); err != nil {
		return Rule{}, "derived rule is invalid: " + err.Error()
	}
	return rule, ""
}

// bestArgMarker picks the argument whose value carries the most specific
// marker. Names are walked in sorted order so the choice is deterministic.
func (h *HeuristicSynth) bestArgMarker(req Request, class string) (string, string) {
	names := argNames(req)
	sort.Strings(names)
	bestName, bestMarker := "", ""
	for _, name := range names {
		values, _ := argValues(req, name)
		for _, v := range values {
			m := findMarker(class, v)
			if m == "" || len(m) < h.minTokenLen() {
				continue
			}
			if len(m) > len(bestMarker) {
				bestName, bestMarker = name, m
			}
		}
	}
	return bestName, bestMarker
}

func (h *HeuristicSynth) bodyMarker(req Request, class string) string {
	m := findMarker(class, req.Body)
	if len(m) < h.minTokenLen() {
		return ""
	}
	return m
}

func (h *HeuristicSynth) pathMarker(req Request, class string) string {
	m := findMarker(class, req.Path())
	if len(m) < h.minTokenLen() {
		return ""
	}
	return m
}

func (h *HeuristicSynth) bestHeaderMarker(req Request, class string) (string, string) {
	seen := make(map[string]bool)
	var names []string
	add := func(k string) {
		lower := strings.ToLower(k)
		if lower == "cookie" || lower == "host" || lower == "content-length" || lower == "content-type" || seen[lower] {
			return
		}
		seen[lower] = true
		names = append(names, k)
	}
	for k := range req.HeaderValues {
		add(k)
	}
	for k := range req.Headers {
		add(k)
	}
	sort.Strings(names)
	bestName, bestMarker := "", ""
	for _, name := range names {
		values, _ := headerValues(req, name)
		for _, v := range values {
			m := findMarker(class, v)
			if m == "" || len(m) < h.minTokenLen() {
				continue
			}
			if len(m) > len(bestMarker) {
				bestName, bestMarker = name, m
			}
		}
	}
	return bestName, bestMarker
}

func (h *HeuristicSynth) bestCookieMarker(req Request, class string) (string, string) {
	rawHeaders, ok := headerValues(req, "Cookie")
	if !ok {
		return "", ""
	}
	seen := make(map[string]bool)
	var names []string
	for _, hdr := range rawHeaders {
		for _, part := range strings.Split(hdr, ";") {
			k, _, hasEq := strings.Cut(strings.TrimSpace(part), "=")
			k = strings.TrimSpace(k)
			if hasEq && k != "" && !seen[k] {
				seen[k] = true
				names = append(names, k)
			}
		}
	}
	sort.Strings(names)
	bestName, bestMarker := "", ""
	for _, name := range names {
		values, _ := cookieValues(req, name)
		for _, v := range values {
			m := findMarker(class, v)
			if m == "" || len(m) < h.minTokenLen() {
				continue
			}
			if len(m) > len(bestMarker) {
				bestName, bestMarker = name, m
			}
		}
	}
	return bestName, bestMarker
}

// SynthesizeWithFeedback implements RefiningSynthesizer: for each rule rejected
// by the shadow gate due to colliding normal traffic, it tries to narrow the
// payload condition using the full observed value (or a longer surrounding
// window) from the originating sample so that the refined rule still matches
// the bypass sample but no longer matches the colliding normal requests.
func (h *HeuristicSynth) SynthesizeWithFeedback(ctx context.Context, samples []Sample, round int, rejected []Verdict) (Proposal, error) {
	byID := make(map[string]Sample, len(samples))
	for _, s := range samples {
		byID[s.ID] = s
	}
	var out Proposal
	seen := make(map[string]bool)
	for _, v := range rejected {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if len(v.Result.MatchedRequests) == 0 {
			continue
		}
		sample, ok := byID[v.Rule.Source]
		if !ok {
			continue
		}
		narrowed, ok := narrowRuleAgainstCollisions(v.Rule, sample, v.Result.MatchedRequests, round, h.now())
		if !ok {
			continue
		}
		fp := narrowed.Fingerprint()
		if seen[fp] {
			continue
		}
		seen[fp] = true
		narrowed.ID = fp
		out.Rules = append(out.Rules, narrowed)
	}
	return out, nil
}

func narrowRuleAgainstCollisions(rule Rule, sample Sample, collisions []Request, round int, now time.Time) (Rule, bool) {
	if len(rule.Conditions) == 0 {
		return Rule{}, false
	}
	// The last condition is the payload marker condition; try widening its
	// specificity to the observed field value (or a bounded window around the
	// marker) that does not appear in any colliding normal request.
	idx := len(rule.Conditions) - 1
	target := rule.Conditions[idx]
	if target.Op != OpContains {
		return Rule{}, false
	}
	vals, ok := fieldValues(sample.Request, target.Field)
	if !ok {
		return Rule{}, false
	}
	lowerMarker := strings.ToLower(target.Value)
	for _, val := range vals {
		if !strings.Contains(strings.ToLower(val), lowerMarker) {
			continue
		}
		candVal := strings.TrimSpace(val)
		if len(candVal) > 96 {
			// Take a bounded window around the marker so the rule stays compact.
			pos := strings.Index(strings.ToLower(candVal), lowerMarker)
			start := pos - 16
			if start < 0 {
				start = 0
			}
			end := pos + len(target.Value) + 16
			if end > len(candVal) {
				end = len(candVal)
			}
			candVal = candVal[start:end]
		}
		if strings.EqualFold(candVal, target.Value) || strings.ContainsAny(candVal, "\r\n") {
			continue
		}
		conds := make([]Condition, len(rule.Conditions))
		copy(conds, rule.Conditions)
		conds[idx].Value = candVal
		refined := rule
		refined.Conditions = conds
		refined.Status = StatusDraft
		refined.Round = round
		refined.CreatedAt = now
		refined.Note = "narrowed after shadow collision"
		if err := refined.Validate(); err != nil {
			continue
		}
		// Verify the narrowed rule still matches the bypass sample and avoids
		// every recorded colliding normal request.
		if matched, err := refined.Matches(sample.Request); err != nil || !matched {
			continue
		}
		clean := true
		for _, col := range collisions {
			if matched, err := refined.Matches(col); err == nil && matched {
				clean = false
				break
			}
		}
		if clean {
			return refined, true
		}
	}
	return Rule{}, false
}

// argNames lists every argument name present in the query string, a urlencoded
// body, a multipart/form-data body, or a JSON body (including dotted nested keys).
func argNames(req Request) []string {
	seen := make(map[string]bool)
	if q := req.Query(); q != "" {
		if vals, err := url.ParseQuery(q); err == nil {
			for name := range vals {
				seen[name] = true
			}
		}
	}
	if req.Body != "" {
		ct := strings.ToLower(req.Header("Content-Type"))
		switch {
		case strings.Contains(ct, "application/x-www-form-urlencoded"):
			if vals, err := url.ParseQuery(req.Body); err == nil {
				for name := range vals {
					seen[name] = true
				}
			}
		case strings.Contains(ct, "multipart/form-data"):
			if fields, ok := parseMultipartFields(req.Header("Content-Type"), req.Body); ok {
				for name := range fields {
					seen[name] = true
				}
			}
		case strings.Contains(ct, "json"):
			var obj map[string]any
			if json.Unmarshal([]byte(req.Body), &obj) == nil {
				collectJSONPaths("", obj, 0, seen)
			}
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	return out
}

func collectJSONPaths(prefix string, obj map[string]any, depth int, out map[string]bool) {
	if depth > 4 {
		return
	}
	for k, v := range obj {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}
		if sub, ok := v.(map[string]any); ok {
			collectJSONPaths(key, sub, depth+1, out)
		} else {
			out[key] = true
		}
	}
}

// findMarker returns the longest marker of the class present in the value. An
// unknown class falls back to every known marker, which keeps the rule anchored
// to an observed payload instead of to a guess about the class.
func findMarker(class, value string) string {
	if value == "" {
		return ""
	}
	markers, ok := payloadMarkers[class]
	if !ok {
		markers = allMarkers()
	}
	lower := strings.ToLower(value)
	best := ""
	for _, m := range markers {
		if strings.Contains(lower, strings.ToLower(m)) && len(m) > len(best) {
			best = m
		}
	}
	return best
}

func allMarkers() []string {
	var out []string
	for _, ms := range payloadMarkers {
		out = append(out, ms...)
	}
	sort.Strings(out)
	return out
}

// pathTemplate replaces volatile path segments with placeholders so a rule
// targets the route shape rather than one identifier.
func pathTemplate(p string) string {
	if p == "" {
		return ""
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		switch {
		case numericSegment.MatchString(s):
			segs[i] = "{n}"
		case hexSegment.MatchString(s):
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

// pathCondition anchors a rule to the route: an exact match when the template
// has no placeholder, otherwise a regex whose placeholders match one segment.
func pathCondition(tmpl string) Condition {
	if !strings.Contains(tmpl, "{") {
		return Condition{Field: FieldPath, Op: OpEquals, Value: tmpl, CaseSensitive: true}
	}
	var b strings.Builder
	b.WriteString("^")
	for i, part := range strings.Split(tmpl, "{") {
		if i == 0 {
			b.WriteString(regexp.QuoteMeta(part))
			continue
		}
		_, rest, found := strings.Cut(part, "}")
		if !found {
			b.WriteString(regexp.QuoteMeta("{" + part))
			continue
		}
		b.WriteString(`[^/]+`)
		b.WriteString(regexp.QuoteMeta(rest))
	}
	b.WriteString("$")
	return Condition{Field: FieldPath, Op: OpRegex, Value: b.String(), CaseSensitive: true}
}
