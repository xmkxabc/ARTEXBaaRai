// Package findingpatch connects ARTEX's own evidence chain to the virtual-patch
// loop, in both directions.
//
// Inbound: a finding plus the traffic evidence bound to it becomes loop input.
// The bindings whose role says "this exchange is the exploit" (proof,
// verification) become bypass samples the attacker replays; the bindings whose
// role says "this exchange is the normal behaviour" (baseline) become the
// normal-traffic corpus the shadow gate proves a rule against. Nothing is
// invented: a sample is built from the recorded request head and the preserved
// request body, byte for byte.
//
// Outbound: replaying those samples through the enforcement point yields the
// verdict vocabulary ARTEX's own retester agent uses — reproduced, fixed,
// inconclusive — together with the negative control that verdict needs. The
// result is rendered as the evidence that agent's record_finding_retest_result
// tool expects, so an operator (or a retest session) can file it unchanged.
//
// The package never writes to ARTEX. A machine retest does not create a retest
// conversation, does not touch finding_retests and never changes a finding's
// handling status: flipping a finding to "Fixed" is a human decision, and the
// retest table is keyed to a conversation-bound session this package has no
// business fabricating.
package findingpatch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/virtualpatch"
)

// Binding roles, as recorded by db.ValidTrafficRole.
const (
	RoleBaseline     = "baseline"
	RoleProof        = "proof"
	RoleVerification = "verification"
	RoleSupporting   = "supporting"
)

var (
	// DefaultSampleRoles are the roles whose exchanges are the exploit itself.
	DefaultSampleRoles = []string{RoleProof, RoleVerification}
	// DefaultCorpusRoles are the roles whose exchanges are normal traffic. A
	// baseline binding is exactly the negative control a retest needs: the same
	// route, without the payload.
	DefaultCorpusRoles = []string{RoleBaseline}
)

// Default body caps. A request body is replayed, so it is kept whole up to a
// size a WAF would still match on; a response body is only context.
const (
	DefaultMaxRequestBody  int64 = 1 << 20
	DefaultMaxResponseBody int64 = 64 << 10
)

// FindingReader is the slice of *db.DB this package needs. It is an interface
// so the bridge can be exercised without PostgreSQL.
type FindingReader interface {
	GetFinding(id int64) (*db.DBFinding, error)
	GetFindingTraffic(ctx context.Context, findingID int64) (*db.FindingTraffic, error)
}

// BodyOpener reads a preserved evidence body. *evidence.Store satisfies it.
type BodyOpener interface {
	OpenBody(snapshot db.TrafficEvidenceSnapshot, side string) (*os.File, int64, error)
}

// Source turns findings into loop input.
type Source struct {
	Findings FindingReader
	Bodies   BodyOpener
	// SampleRoles overrides DefaultSampleRoles.
	SampleRoles []string
	// CorpusRoles overrides DefaultCorpusRoles.
	CorpusRoles []string
	// MaxRequestBody and MaxResponseBody cap how much of a preserved body is
	// copied into a sample. A truncated request body is reported, never
	// silently shortened.
	MaxRequestBody  int64
	MaxResponseBody int64
	// MaxSamples and MaxCorpus cap the output size (0 = unlimited).
	MaxSamples int
	MaxCorpus  int
}

func (s *Source) sampleRoles() map[string]bool { return roleSet(s.SampleRoles, DefaultSampleRoles) }
func (s *Source) corpusRoles() map[string]bool { return roleSet(s.CorpusRoles, DefaultCorpusRoles) }

func roleSet(roles, fallback []string) map[string]bool {
	if len(roles) == 0 {
		roles = fallback
	}
	out := make(map[string]bool, len(roles))
	for _, r := range roles {
		if r = strings.TrimSpace(r); r != "" {
			out[r] = true
		}
	}
	return out
}

func (s *Source) maxRequestBody() int64 {
	if s.MaxRequestBody > 0 {
		return s.MaxRequestBody
	}
	return DefaultMaxRequestBody
}

func (s *Source) maxResponseBody() int64 {
	if s.MaxResponseBody > 0 {
		return s.MaxResponseBody
	}
	return DefaultMaxResponseBody
}

// Samples builds one bypass sample per proof/verification binding of the given
// findings. A binding that cannot be turned into a replayable request is
// reported as a skip — the loop must never be fed a sample that was guessed at.
func (s *Source) Samples(ctx context.Context, findingIDs ...int64) ([]virtualpatch.Sample, []virtualpatch.Skip, error) {
	var out []virtualpatch.Sample
	var skipped []virtualpatch.Skip
	err := s.eachBinding(ctx, findingIDs, s.sampleRoles(), func(f *db.DBFinding, b db.FindingTrafficBinding) error {
		req, truncated, err := s.request(b.Snapshot)
		if err != nil {
			skipped = append(skipped, virtualpatch.Skip{SampleID: b.SnapshotID, Reason: err.Error()})
			return nil
		}
		sample := virtualpatch.Sample{
			ID:        b.SnapshotID,
			VulnClass: strings.TrimSpace(f.VulnClass),
			FindingID: f.ID,
			Request:   req,
			Response:  s.response(b.Snapshot),
			Evidence:  bindingNote(f, b, truncated),
		}
		out = append(out, sample)
		if s.MaxSamples > 0 && len(out) >= s.MaxSamples {
			return errStopIterating
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStopIterating) {
		return out, skipped, err
	}
	return out, skipped, nil
}

// Corpus builds the normal-traffic replay set from the baseline bindings of the
// given findings. Unlike Samples it fails on an unusable binding: a silently
// short corpus would let a false-positive rule through the shadow gate.
func (s *Source) Corpus(ctx context.Context, findingIDs ...int64) (*virtualpatch.Corpus, error) {
	c := &virtualpatch.Corpus{Source: fmt.Sprintf("artex baseline evidence of findings %s", joinIDs(findingIDs))}
	err := s.eachBinding(ctx, findingIDs, s.corpusRoles(), func(_ *db.DBFinding, b db.FindingTrafficBinding) error {
		req, _, err := s.request(b.Snapshot)
		if err != nil {
			return fmt.Errorf("baseline binding %s: %w", b.SnapshotID, err)
		}
		c.Requests = append(c.Requests, req)
		if s.MaxCorpus > 0 && len(c.Requests) >= s.MaxCorpus {
			return errStopIterating
		}
		return nil
	})
	if err != nil && !errors.Is(err, errStopIterating) {
		return nil, err
	}
	return c, nil
}

var errStopIterating = errors.New("stop iterating")

// eachBinding walks the bindings of the given findings whose role is in roles,
// deduplicated by snapshot id (the same exchange can be bound to two findings).
func (s *Source) eachBinding(ctx context.Context, findingIDs []int64, roles map[string]bool, fn func(*db.DBFinding, db.FindingTrafficBinding) error) error {
	if s == nil || s.Findings == nil {
		return errors.New("findingpatch: no finding reader configured")
	}
	if len(roles) == 0 {
		return errors.New("findingpatch: no binding roles selected")
	}
	seen := make(map[string]bool)
	for _, id := range findingIDs {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := s.Findings.GetFinding(id)
		if err != nil {
			return fmt.Errorf("read finding %d: %w", id, err)
		}
		if f == nil {
			return fmt.Errorf("finding %d does not exist", id)
		}
		traffic, err := s.Findings.GetFindingTraffic(ctx, id)
		if err != nil {
			return fmt.Errorf("read traffic bound to finding %d: %w", id, err)
		}
		if traffic == nil {
			continue
		}
		for _, b := range traffic.Bindings {
			if !roles[b.Role] || seen[b.SnapshotID] {
				continue
			}
			seen[b.SnapshotID] = true
			if err := fn(f, b); err != nil {
				return err
			}
		}
	}
	return nil
}

// request rebuilds the recorded request: head first (it carries the raw target
// and the headers an authenticated replay needs), metadata as the fallback.
func (s *Source) request(snap db.TrafficEvidenceSnapshot) (virtualpatch.Request, bool, error) {
	method, target, headers := parseRequestHead(snap.ReqHead)
	if method == "" {
		method = strings.TrimSpace(snap.Method)
	}
	if target == "" {
		target = strings.TrimSpace(snap.URL)
	}
	if method == "" || target == "" {
		return virtualpatch.Request{}, false, errors.New("bound traffic has neither a request head nor a method/URL to replay")
	}
	body, truncated, err := s.body(snap, "request", s.maxRequestBody())
	if err != nil {
		return virtualpatch.Request{}, false, err
	}
	return virtualpatch.Request{
		Method:  method,
		URL:     target,
		Headers: replayableHeaders(headers),
		Body:    body,
	}, truncated, nil
}

// response is context only: a body that cannot be read leaves the response
// empty rather than failing the sample.
func (s *Source) response(snap db.TrafficEvidenceSnapshot) virtualpatch.Response {
	status, headers := parseResponseHead(snap.RespHead)
	if status == 0 {
		status = snap.Status
	}
	body, _, err := s.body(snap, "response", s.maxResponseBody())
	if err != nil {
		body = ""
	}
	return virtualpatch.Response{Status: status, Headers: headers, Body: body}
}

// body reads a preserved evidence body, capped. A snapshot with no body on that
// side never touches the evidence store.
func (s *Source) body(snap db.TrafficEvidenceSnapshot, side string, max int64) (string, bool, error) {
	length, hash := snap.ReqLen, snap.ReqHash
	if side == "response" {
		length, hash = snap.RespLen, snap.RespHash
	}
	if length <= 0 || hash == "" {
		return "", false, nil
	}
	if s.Bodies == nil {
		return "", false, fmt.Errorf("evidence body of %d byte(s) is preserved but no evidence store is configured", length)
	}
	f, _, err := s.Bodies.OpenBody(snap, side)
	if err != nil {
		return "", false, fmt.Errorf("open %s body: %w", side, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return "", false, fmt.Errorf("read %s body: %w", side, err)
	}
	if int64(len(raw)) > max {
		return string(raw[:max]), true, nil
	}
	return string(raw), false, nil
}

func bindingNote(f *db.DBFinding, b db.FindingTrafficBinding, truncated bool) string {
	parts := []string{fmt.Sprintf("finding #%d", f.ID)}
	if name := strings.TrimSpace(f.Name); name != "" {
		parts = append(parts, name)
	} else if class := strings.TrimSpace(f.VulnClass); class != "" {
		parts = append(parts, class)
	}
	parts = append(parts, "role "+b.Role)
	if note := strings.TrimSpace(b.Note); note != "" {
		parts = append(parts, note)
	}
	if truncated {
		parts = append(parts, "request body truncated to the sample cap")
	}
	return strings.Join(parts, " · ")
}

func joinIDs(ids []int64) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, strconv.FormatInt(id, 10))
	}
	return strings.Join(parts, ",")
}

// parseRequestHead reads a recorded request head ("GET /a?b HTTP/1.1" plus
// header lines). It is parsed by hand rather than through net/http because the
// head is wire text that may carry a target net/http would reject, and the raw
// target is exactly what has to survive.
func parseRequestHead(head string) (method, target string, headers map[string]string) {
	lines := headLines(head)
	if len(lines) == 0 {
		return "", "", nil
	}
	if fields := strings.Fields(lines[0]); len(fields) >= 2 {
		method, target = fields[0], fields[1]
	}
	return method, target, parseHeaderLines(lines[1:])
}

// parseResponseHead reads a recorded response head.
func parseResponseHead(head string) (int, map[string]string) {
	lines := headLines(head)
	if len(lines) == 0 {
		return 0, nil
	}
	status := 0
	if fields := strings.Fields(lines[0]); len(fields) >= 2 {
		if n, err := strconv.Atoi(fields[1]); err == nil {
			status = n
		}
	}
	return status, parseHeaderLines(lines[1:])
}

func headLines(head string) []string {
	if strings.TrimSpace(head) == "" {
		return nil
	}
	raw := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			break // end of the head
		}
		out = append(out, line)
	}
	return out
}

// parseHeaderLines folds obs-fold continuations and keeps the first value of a
// repeated header, which is what the matcher view (a map) can represent.
func parseHeaderLines(lines []string) map[string]string {
	if len(lines) == 0 {
		return nil
	}
	out := make(map[string]string, len(lines))
	last := ""
	for _, line := range lines {
		if line == "" {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && last != "" {
			out[last] = strings.TrimSpace(out[last] + " " + strings.TrimSpace(line))
			continue
		}
		name, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, exists := out[name]; !exists {
			out[name] = strings.TrimSpace(value)
		}
		last = name
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// droppedHeaders never survive into a replayed request: they describe the
// original connection, not the exchange. The ARTEX replay nonce is dropped too
// — a recorded nonce is long dead, and replaying it would ask the capture proxy
// for a bypass that no longer exists.
var droppedHeaders = map[string]bool{
	"connection":           true,
	"keep-alive":           true,
	"proxy-connection":     true,
	"content-length":       true,
	"transfer-encoding":    true,
	"te":                   true,
	"trailer":              true,
	"upgrade":              true,
	"x-artex-replay-nonce": true,
}

func replayableHeaders(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if droppedHeaders[strings.ToLower(strings.TrimSpace(k))] {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
