package findingpatch

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/virtualpatch"
)

type fakeFindings struct {
	findings map[int64]*db.DBFinding
	traffic  map[int64]*db.FindingTraffic
	err      error
}

func (f *fakeFindings) GetFinding(id int64) (*db.DBFinding, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.findings[id], nil
}

func (f *fakeFindings) GetFindingTraffic(_ context.Context, id int64) (*db.FindingTraffic, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.traffic[id], nil
}

type fakeBodies struct {
	t     *testing.T
	blobs map[string][]byte
}

func (b *fakeBodies) OpenBody(snap db.TrafficEvidenceSnapshot, side string) (*os.File, int64, error) {
	hash := snap.ReqHash
	if side == "response" {
		hash = snap.RespHash
	}
	raw, ok := b.blobs[hash]
	if !ok {
		b.t.Fatalf("no preserved body for %s hash %q", side, hash)
	}
	path := filepath.Join(b.t.TempDir(), hash+".bin")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return nil, 0, err
	}
	f, err := os.Open(path)
	return f, int64(len(raw)), err
}

func binding(id, role, method, target, reqHead, respHead string, reqBody, respBody []byte) db.FindingTrafficBinding {
	snap := db.TrafficEvidenceSnapshot{
		ID:              id,
		SourceTrafficID: "src-" + id,
		URL:             "https://shop.example.com" + target,
		Method:          method,
		Status:          200,
		ReqHead:         reqHead,
		RespHead:        respHead,
		ReqLen:          int64(len(reqBody)),
		RespLen:         int64(len(respBody)),
	}
	if len(reqBody) > 0 {
		snap.ReqHash = "req-" + id
	}
	if len(respBody) > 0 {
		snap.RespHash = "resp-" + id
	}
	return db.FindingTrafficBinding{ID: 1, SnapshotID: id, Role: role, Snapshot: snap}
}

const (
	proofHead  = "POST /search/42?q=1%20union%20select%20username-- HTTP/1.1\r\nHost: shop.example.com\r\nCookie: session=abc\r\nContent-Length: 9\r\nConnection: keep-alive\r\nX-ARTEX-Replay-Nonce: dead\r\n\r\n"
	proofResp  = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
	baseHead   = "GET /search/42?q=shoes HTTP/1.1\r\nHost: shop.example.com\r\nCookie: session=abc\r\n\r\n"
	baseResp   = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
	brokenHead = ""
)

func newSource(t *testing.T, bodies *fakeBodies, bindings ...db.FindingTrafficBinding) *Source {
	t.Helper()
	src := &Source{
		Findings: &fakeFindings{
			findings: map[int64]*db.DBFinding{7: {ID: 7, VulnClass: "sqli", Name: "Union injection in search"}},
			traffic:  map[int64]*db.FindingTraffic{7: {FindingID: 7, Bindings: bindings}},
		},
	}
	if bodies != nil {
		src.Bodies = bodies
	}
	return src
}

// The proof binding becomes a replayable sample: raw target, auth headers and
// the preserved body; the baseline and supporting bindings do not.
func TestSamplesComeFromProofBindings(t *testing.T) {
	bodies := &fakeBodies{t: t, blobs: map[string][]byte{
		"req-proof":  []byte("q=shoes&x"),
		"resp-proof": []byte("user: admin\n"),
	}}
	src := newSource(t, bodies,
		binding("proof", RoleProof, "POST", "/search/42?q=1%20union%20select%20username--", proofHead, proofResp, []byte("q=shoes&x"), []byte("user: admin\n")),
		binding("base", RoleBaseline, "GET", "/search/42?q=shoes", baseHead, baseResp, nil, nil),
		binding("sup", RoleSupporting, "GET", "/search/42", baseHead, baseResp, nil, nil),
	)

	samples, skipped, err := src.Samples(context.Background(), 7)
	if err != nil {
		t.Fatalf("Samples: %v", err)
	}
	if len(skipped) != 0 {
		t.Fatalf("skipped = %+v, want none", skipped)
	}
	if len(samples) != 1 {
		t.Fatalf("samples = %d, want 1", len(samples))
	}
	s := samples[0]
	if s.ID != "proof" || s.FindingID != 7 || s.VulnClass != "sqli" {
		t.Fatalf("sample identity = %+v", s)
	}
	if s.Request.Method != "POST" {
		t.Fatalf("method = %q", s.Request.Method)
	}
	// The raw target survives: an exploit that only works encoded must replay
	// encoded.
	if s.Request.URL != "/search/42?q=1%20union%20select%20username--" {
		t.Fatalf("url = %q", s.Request.URL)
	}
	if s.Request.Body != "q=shoes&x" {
		t.Fatalf("body = %q", s.Request.Body)
	}
	if got := s.Request.Header("Cookie"); got != "session=abc" {
		t.Fatalf("cookie = %q, want the recorded session", got)
	}
	for _, dropped := range []string{"Content-Length", "Connection", "X-ARTEX-Replay-Nonce"} {
		if v := s.Request.Header(dropped); v != "" {
			t.Fatalf("header %s should not be replayed, got %q", dropped, v)
		}
	}
	if s.Response.Status != 200 || !strings.Contains(s.Response.Body, "admin") {
		t.Fatalf("response = %+v", s.Response)
	}
}

// The baseline binding is the shadow gate's normal traffic.
func TestCorpusComesFromBaselineBindings(t *testing.T) {
	src := newSource(t, &fakeBodies{t: t},
		binding("proof", RoleProof, "POST", "/search/42?q=1%20union%20select%20username--", proofHead, proofResp, nil, nil),
		binding("base", RoleBaseline, "GET", "/search/42?q=shoes", baseHead, baseResp, nil, nil),
	)
	corpus, err := src.Corpus(context.Background(), 7)
	if err != nil {
		t.Fatalf("Corpus: %v", err)
	}
	if len(corpus.Requests) != 1 {
		t.Fatalf("corpus = %d request(s), want 1", len(corpus.Requests))
	}
	if got := corpus.Requests[0].Query(); got != "q=shoes" {
		t.Fatalf("corpus query = %q", got)
	}
}

// A corpus that silently loses entries would let a false-positive rule through,
// so an unusable baseline binding fails the load.
func TestCorpusFailsOnUnusableBinding(t *testing.T) {
	src := newSource(t, &fakeBodies{t: t},
		binding("base", RoleBaseline, "", "", brokenHead, baseResp, nil, nil),
	)
	if _, err := src.Corpus(context.Background(), 7); err == nil {
		t.Fatal("Corpus should fail when a baseline binding cannot be replayed")
	}
}

// A binding with nothing to replay is skipped, never guessed at.
func TestSamplesSkipUnusableBinding(t *testing.T) {
	src := newSource(t, &fakeBodies{t: t},
		binding("proof", RoleProof, "", "", brokenHead, proofResp, nil, nil),
	)
	samples, skipped, err := src.Samples(context.Background(), 7)
	if err != nil {
		t.Fatalf("Samples: %v", err)
	}
	if len(samples) != 0 {
		t.Fatalf("samples = %d, want 0", len(samples))
	}
	if len(skipped) != 1 || skipped[0].SampleID != "proof" {
		t.Fatalf("skipped = %+v", skipped)
	}
}

// A preserved body with no evidence store configured is reported, not dropped
// and not replaced by an empty body.
func TestSamplesSkipWhenBodyStoreIsMissing(t *testing.T) {
	src := newSource(t, nil,
		binding("proof", RoleProof, "POST", "/search/42?q=1", proofHead, proofResp, []byte("q=1"), nil),
	)
	samples, skipped, err := src.Samples(context.Background(), 7)
	if err != nil {
		t.Fatalf("Samples: %v", err)
	}
	if len(samples) != 0 || len(skipped) != 1 {
		t.Fatalf("samples = %d, skipped = %+v", len(samples), skipped)
	}
	if !strings.Contains(skipped[0].Reason, "evidence store") {
		t.Fatalf("skip reason = %q", skipped[0].Reason)
	}
}

func TestSamplesTruncationIsReported(t *testing.T) {
	bodies := &fakeBodies{t: t, blobs: map[string][]byte{"req-proof": []byte("0123456789")}}
	src := newSource(t, bodies,
		binding("proof", RoleProof, "POST", "/search/42?q=1", proofHead, proofResp, []byte("0123456789"), nil),
	)
	src.MaxRequestBody = 4
	samples, _, err := src.Samples(context.Background(), 7)
	if err != nil {
		t.Fatalf("Samples: %v", err)
	}
	if len(samples) != 1 || samples[0].Request.Body != "0123" {
		t.Fatalf("sample body = %+v", samples)
	}
	if !strings.Contains(samples[0].Evidence, "truncated") {
		t.Fatalf("truncation not reported: %q", samples[0].Evidence)
	}
}

func TestUnknownFindingIsAnError(t *testing.T) {
	src := &Source{Findings: &fakeFindings{findings: map[int64]*db.DBFinding{}, traffic: map[int64]*db.FindingTraffic{}}}
	if _, _, err := src.Samples(context.Background(), 99); err == nil {
		t.Fatal("an unknown finding id must not be silently ignored")
	}
}

// A sample must never be built from a guess: with no roles selected there is
// nothing to do and the caller is told.
func TestSourceRequiresRoles(t *testing.T) {
	src := &Source{Findings: &fakeFindings{}, SampleRoles: []string{"  "}}
	if _, _, err := src.Samples(context.Background(), 7); err == nil {
		t.Fatal("Samples should refuse to run with no roles")
	}
}

func TestParseRequestHeadKeepsRawTargetAndFoldsContinuations(t *testing.T) {
	head := "GET /a%2Fb?x=1 HTTP/1.1\r\nHost: h\r\nX-Long: one\r\n  two\r\nX-Dup: first\r\nX-Dup: second\r\n\r\nignored body line\r\n"
	method, target, headers := parseRequestHead(head)
	if method != "GET" || target != "/a%2Fb?x=1" {
		t.Fatalf("method=%q target=%q", method, target)
	}
	if headers["X-Long"] != "one two" {
		t.Fatalf("obs-fold = %q", headers["X-Long"])
	}
	if headers["X-Dup"] != "first" {
		t.Fatalf("duplicate header = %q, want the first value", headers["X-Dup"])
	}
}

func TestParseResponseHeadReadsStatus(t *testing.T) {
	status, headers := parseResponseHead("HTTP/1.1 403 Forbidden\r\nX-Virtual-Patch: r-1\r\n\r\n")
	if status != 403 || headers["X-Virtual-Patch"] != "r-1" {
		t.Fatalf("status=%d headers=%v", status, headers)
	}
}

// The sample the loop sees must be the bytes the evidence holds: verify the
// conversion against a rule matcher, not just against the struct.
func TestSampleIsMatchableByARule(t *testing.T) {
	bodies := &fakeBodies{t: t, blobs: map[string][]byte{"req-proof": []byte("q=1")}}
	src := newSource(t, bodies,
		binding("proof", RoleProof, "POST", "/search/42?q=1%20union%20select%20username--", proofHead, proofResp, []byte("q=1"), nil),
	)
	samples, _, err := src.Samples(context.Background(), 7)
	if err != nil {
		t.Fatalf("Samples: %v", err)
	}
	rule := virtualpatch.Rule{
		Conditions: []virtualpatch.Condition{
			{Field: virtualpatch.FieldPath, Op: virtualpatch.OpEquals, Value: "/search/42", CaseSensitive: true},
			{Field: "arg:q", Op: virtualpatch.OpContains, Value: "union select"},
		},
		Action: virtualpatch.ActionBlock,
	}
	ok, err := rule.Matches(samples[0].Request)
	if err != nil {
		t.Fatalf("Matches: %v", err)
	}
	if !ok {
		t.Fatal("a rule derived from the recorded request should match the sample built from it")
	}
}
