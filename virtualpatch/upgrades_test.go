package virtualpatch

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRegexCaseInsensitiveParity(t *testing.T) {
	rule := Rule{
		ID:        "re-ci",
		Name:      "case-insensitive path regex",
		VulnClass: "path_traversal",
		Action:    ActionBlock,
		Conditions: []Condition{
			{Field: FieldPath, Op: OpRegex, Value: `^/Admin/[^/]+$`, CaseSensitive: false},
		},
	}
	ok, err := rule.Matches(Request{Method: "GET", URL: "https://example.com/admin/panel"})
	if err != nil || !ok {
		t.Fatalf("case-insensitive OpRegex failed to match lowercase path: ok=%v err=%v", ok, err)
	}
	modsec, err := ModSecurityRules([]Rule{rule}, 200000)
	if err != nil {
		t.Fatalf("ModSecurityRules: %v", err)
	}
	if !strings.Contains(modsec, `phase:1`) {
		t.Fatalf("header/path-only rule should render in phase:1: %s", modsec)
	}
	if !strings.Contains(modsec, `"@rx (?i)^/Admin/[^/]+$"`) {
		t.Fatalf("case-insensitive @rx must prepend (?i): %s", modsec)
	}
	if strings.Contains(modsec, "t:lowercase") {
		t.Fatalf("case-insensitive @rx must not add t:lowercase: %s", modsec)
	}
}

func TestModSecurityEscapesBackslashAndRejectsMacro(t *testing.T) {
	backslashRule := Rule{
		ID:        "bs-1",
		Name:      "windows path",
		VulnClass: "path_traversal",
		Action:    ActionBlock,
		Conditions: []Condition{
			{Field: ArgPrefix + "f", Op: OpContains, Value: `c:\windows\`},
		},
	}
	out, err := ModSecurityRules([]Rule{backslashRule}, 300000)
	if err != nil {
		t.Fatalf("ModSecurityRules: %v", err)
	}
	if !strings.Contains(out, `@contains c:\\windows\\`) {
		t.Fatalf("trailing backslash must be escaped: %s", out)
	}

	macroRule := Rule{
		ID:        "macro-1",
		Action:    ActionBlock,
		Conditions: []Condition{
			{Field: ArgPrefix + "q", Op: OpContains, Value: `%{TX.0}`},
		},
	}
	if _, err := ModSecurityRules([]Rule{macroRule}, 300001); err == nil {
		t.Fatal("ModSecurity macro syntax in literal operator must be refused")
	}
}

func TestShadowGateRejectsEmptyCorpusAndChecksRouteCoverage(t *testing.T) {
	rule := Rule{
		ID:        "r-route",
		VulnClass: "sqli",
		Action:    ActionBlock,
		Conditions: []Condition{
			{Field: FieldPath, Op: OpEquals, Value: "/unseen-route", CaseSensitive: true},
			{Field: FieldMethod, Op: OpEquals, Value: "GET", CaseSensitive: true},
			{Field: ArgPrefix + "q", Op: OpContains, Value: "union select"},
		},
	}
	if _, err := (&Validator{}).Validate(context.Background(), []Rule{rule}, &Corpus{}); err == nil {
		t.Fatal("empty corpus must be rejected by Validator.Validate")
	}
	verdicts, err := (&Validator{MinRouteSamples: 1}).Validate(context.Background(), []Rule{rule}, benignCorpus())
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if verdicts[0].Passed || !strings.Contains(verdicts[0].Reason, "insufficient route coverage") {
		t.Fatalf("unexercised route must fail when MinRouteSamples=1: %+v", verdicts[0])
	}
	if verdicts[0].Result.RouteCovered != 0 {
		t.Fatalf("RouteCovered = %d, want 0", verdicts[0].Result.RouteCovered)
	}
}

func TestEngineRefinementNarrowsCollidingRule(t *testing.T) {
	backend := vulnerableBackend(t)
	gate, gateSrv := newGateServer(t, backend.URL)

	corpus := benignCorpus()
	corpus.Requests = append(corpus.Requests, Request{
		Method: "GET",
		URL:    "https://shop.example.com/search/42?q=union%20select%20tutorial",
	})
	seed := Sample{ID: "s-1", VulnClass: "sqli", Request: Request{
		Method: "GET",
		URL:    "https://shop.example.com/search/42?q=1'%20union%20select%20username--",
	}}
	e := &Engine{
		Synth:            &HeuristicSynth{Now: fixedClock()},
		Attacker:         &ReplayAttacker{BaseURL: gateSrv.URL, Samples: []Sample{seed}},
		Activator:        NewGateActivator(gate),
		Corpus:           corpus,
		MaxRounds:        4,
		EnableRefinement: true,
	}
	rep, err := e.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !rep.Converged || len(rep.FinalRules) != 1 {
		t.Fatalf("refinement should narrow colliding rule and converge: %+v", rep)
	}
	// Colliding normal traffic must still pass through the gate.
	okResp, err := http.Get(gateSrv.URL + "/search/42?q=union%20select%20tutorial")
	if err != nil {
		t.Fatal(err)
	}
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("normal colliding request was blocked: %d", okResp.StatusCode)
	}
}

func TestSynthesizeHeaderCookieNestedJSONAndMultipart(t *testing.T) {
	synth := &HeuristicSynth{Now: fixedClock()}

	// 1. Header sample
	hdrProp, err := synth.Synthesize(context.Background(), []Sample{{
		ID: "hdr-1", VulnClass: "ssrf",
		Request: Request{
			Method:  "GET",
			URL:     "https://api.example.com/proxy",
			Headers: map[string]string{"X-Callback": "http://169.254.169.254/latest"},
		},
	}}, 1)
	if err != nil || len(hdrProp.Rules) != 1 {
		t.Fatalf("header synthesis failed: %+v %v", hdrProp, err)
	}
	if hdrProp.Rules[0].Conditions[2].Field != HeaderPrefix+"X-Callback" {
		t.Fatalf("expected header condition, got %+v", hdrProp.Rules[0].Conditions)
	}

	// 2. Cookie sample
	ckProp, err := synth.Synthesize(context.Background(), []Sample{{
		ID: "ck-1", VulnClass: "sqli",
		Request: Request{
			Method:  "GET",
			URL:     "https://api.example.com/profile",
			Headers: map[string]string{"Cookie": "theme=dark; session=1' union select 1--"},
		},
	}}, 1)
	if err != nil || len(ckProp.Rules) != 1 {
		t.Fatalf("cookie synthesis failed: %+v %v", ckProp, err)
	}
	if ckProp.Rules[0].Conditions[2].Field != CookiePrefix+"session" {
		t.Fatalf("expected cookie condition, got %+v", ckProp.Rules[0].Conditions)
	}
	modsec, err := ModSecurityRules(ckProp.Rules, 400000)
	if err != nil || !strings.Contains(modsec, "REQUEST_COOKIES:session") || !strings.Contains(modsec, "phase:1") {
		t.Fatalf("cookie ModSecurity rule unexpected: %s (%v)", modsec, err)
	}

	// 3. Nested JSON sample
	jsonProp, err := synth.Synthesize(context.Background(), []Sample{{
		ID: "json-1", VulnClass: "xss",
		Request: Request{
			Method:  "POST",
			URL:     "https://api.example.com/graphql",
			Headers: map[string]string{"Content-Type": "application/json"},
			Body:    `{"variables":{"input":"<script>alert(1)</script>"}}`,
		},
	}}, 1)
	if err != nil || len(jsonProp.Rules) != 1 {
		t.Fatalf("nested JSON synthesis failed: %+v %v", jsonProp, err)
	}
	if jsonProp.Rules[0].Conditions[2].Field != ArgPrefix+"variables.input" {
		t.Fatalf("expected nested JSON arg condition, got %+v", jsonProp.Rules[0].Conditions)
	}

	// 4. Multipart form sample
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("note", "<script>alert(1)</script>")
	_ = mw.Close()
	mpProp, err := synth.Synthesize(context.Background(), []Sample{{
		ID: "mp-1", VulnClass: "xss",
		Request: Request{
			Method:  "POST",
			URL:     "https://api.example.com/upload",
			Headers: map[string]string{"Content-Type": mw.FormDataContentType()},
			Body:    mpBuf.String(),
		},
	}}, 1)
	if err != nil || len(mpProp.Rules) != 1 || mpProp.Rules[0].Conditions[2].Field != ArgPrefix+"note" {
		t.Fatalf("multipart synthesis failed: %+v %v", mpProp, err)
	}
}

func TestGateHideBlockHeaderMultiHeaderTTLAndActionLog(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer backend.Close()
	gate, gateSrv := newGateServer(t, backend.URL)
	gate.SetExposeBlockHeader(false)

	past := time.Now().Add(-time.Minute)
	gate.SetRules([]Rule{
		{
			ID: "expired-1", Action: ActionBlock, ExpiresAt: &past,
			Conditions: []Condition{{Field: FieldPath, Op: OpEquals, Value: "/expired", CaseSensitive: true}},
		},
		{
			ID: "log-only", Action: ActionLog,
			Conditions: []Condition{{Field: FieldPath, Op: OpEquals, Value: "/canary-log", CaseSensitive: true}},
		},
		{
			ID: "multi-hdr", Action: ActionBlock,
			Conditions: []Condition{{Field: HeaderPrefix + "X-Tag", Op: OpContains, Value: "bad-value"}},
		},
	})

	// Expired rule must not block.
	r1, err := http.Get(gateSrv.URL + "/expired")
	if err != nil {
		t.Fatal(err)
	}
	r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("expired rule blocked request: %d", r1.StatusCode)
	}

	// ActionLog rule must log without blocking.
	r2, err := http.Get(gateSrv.URL + "/canary-log")
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusOK || gate.Logged() != 1 {
		t.Fatalf("ActionLog rule status=%d logged=%d", r2.StatusCode, gate.Logged())
	}

	// Repeated header where second value carries the signature must still be blocked,
	// and X-Virtual-Patch must stay hidden when ExposeBlockHeader is false.
	req, _ := http.NewRequest(http.MethodGet, gateSrv.URL+"/ok", nil)
	req.Header.Add("X-Tag", "benign-first")
	req.Header.Add("X-Tag", "bad-value-second")
	r3, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r3.Body.Close()
	if r3.StatusCode != http.StatusForbidden {
		t.Fatalf("second header value was not caught: %d", r3.StatusCode)
	}
	if h := r3.Header.Get(GateBlockedHeader); h != "" {
		t.Fatalf("X-Virtual-Patch leaked when hidden: %q", h)
	}
}

func TestLayer1InlineDeceptionInGate(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cached" {
			w.Header().Set("Cache-Control", "public, max-age=3600")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<html><body>hello</body></html>")
	}))
	defer backend.Close()
	gate, gateSrv := newGateServer(t, backend.URL)

	var hits []DecoyEvent
	dec, err := NewDeception(DecoyBundle{
		Version:             "v1",
		CanaryHTML:          `<a href="/internal/build" style="display:none">build</a>`,
		AllowlistUserAgents: []string{"Googlebot"},
		Routes: []DecoyRoute{{
			Path:        "/internal/build",
			Status:      http.StatusOK,
			ContentType: "application/json",
			Body:        `{"env":"staging","build":"fake-000"}`,
		}},
	})
	if err != nil {
		t.Fatalf("NewDeception: %v", err)
	}
	dec.OnHit(func(ev DecoyEvent) { hits = append(hits, ev) })
	gate.SetDeception(dec)

	// 1. Dynamic HTML response gets canary injected for regular clients.
	r1, err := http.Get(gateSrv.URL + "/index")
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := io.ReadAll(r1.Body)
	r1.Body.Close()
	if !strings.Contains(string(b1), "/internal/build") {
		t.Fatalf("canary not injected into dynamic HTML: %s", string(b1))
	}

	// 2. Cache-Control: public response must NOT be modified.
	r2, err := http.Get(gateSrv.URL + "/cached")
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if strings.Contains(string(b2), "/internal/build") {
		t.Fatalf("public cacheable response must not get canary: %s", string(b2))
	}

	// 3. Allowlisted crawler (Googlebot) gets clean HTML without canary.
	botReq, _ := http.NewRequest(http.MethodGet, gateSrv.URL+"/index", nil)
	botReq.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")
	r3, err := http.DefaultClient.Do(botReq)
	if err != nil {
		t.Fatal(err)
	}
	b3, _ := io.ReadAll(r3.Body)
	r3.Body.Close()
	if strings.Contains(string(b3), "/internal/build") {
		t.Fatalf("allowlisted bot must not get canary: %s", string(b3))
	}

	// 4. Probing the decoy route serves deterministic static content and emits telemetry.
	r4, err := http.Get(gateSrv.URL + "/internal//./build")
	if err != nil {
		t.Fatal(err)
	}
	b4, _ := io.ReadAll(r4.Body)
	r4.Body.Close()
	if r4.StatusCode != http.StatusOK || !strings.Contains(string(b4), "fake-000") {
		t.Fatalf("decoy route response unexpected: %d %s", r4.StatusCode, string(b4))
	}
	if dec.Hits() != 1 || len(hits) != 1 || hits[0].Path != "/internal/build" {
		t.Fatalf("decoy telemetry unexpected: hits=%d events=%+v", dec.Hits(), hits)
	}
}
