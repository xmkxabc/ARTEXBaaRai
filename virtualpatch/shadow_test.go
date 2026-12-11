package virtualpatch

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func benignCorpus() *Corpus {
	return &Corpus{Requests: []Request{
		{Method: "GET", URL: "https://shop.example.com/search/42?q=shoes"},
		{Method: "GET", URL: "https://shop.example.com/search/7?q=winter%20jacket"},
		{Method: "POST", URL: "https://shop.example.com/comment", Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, Body: "body=great+shop"},
		{Method: "GET", URL: "https://shop.example.com/cart"},
	}}
}

func TestShadowGateRejectsRuleThatBlocksNormalTraffic(t *testing.T) {
	rule := Rule{
		ID:        "r-fp",
		VulnClass: "sqli",
		Action:    ActionBlock,
		Conditions: []Condition{
			{Field: FieldPath, Op: OpPrefix, Value: "/search"},
			{Field: ArgPrefix + "q", Op: OpExists},
		},
	}
	v := &Validator{}
	verdicts, err := v.Validate(context.Background(), []Rule{rule}, benignCorpus())
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if len(verdicts) != 1 {
		t.Fatalf("want 1 verdict, got %d", len(verdicts))
	}
	got := verdicts[0]
	if got.Passed {
		t.Fatal("rule that blocks normal traffic must fail the gate")
	}
	if got.Result.Matched != 2 || got.Result.Evaluated != 4 {
		t.Fatalf("shadow result = %+v, want 2 of 4 matched", got.Result)
	}
	if len(got.Result.Examples) == 0 || !strings.Contains(got.Reason, "would be blocked") {
		t.Fatalf("verdict must explain the false block: %+v", got)
	}
}

func TestShadowGatePassesNarrowRule(t *testing.T) {
	rule := Rule{
		ID:        "r-ok",
		VulnClass: "sqli",
		Action:    ActionBlock,
		Conditions: []Condition{
			{Field: FieldPath, Op: OpRegex, Value: `^/search/[^/]+$`, CaseSensitive: true},
			{Field: ArgPrefix + "q", Op: OpContains, Value: "union select"},
		},
	}
	verdicts, err := (&Validator{}).Validate(context.Background(), []Rule{rule}, benignCorpus())
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !verdicts[0].Passed || verdicts[0].Result.Matched != 0 {
		t.Fatalf("narrow rule should pass: %+v", verdicts[0])
	}
}

func TestShadowGateFailsOnServiceHealth(t *testing.T) {
	rule := Rule{ID: "r", Action: ActionBlock, Conditions: []Condition{{Field: FieldPath, Op: OpEquals, Value: "/nowhere", CaseSensitive: true}}}
	v := &Validator{HealthCheck: func(context.Context) error { return errors.New("upstream 503") }}
	verdicts, err := v.Validate(context.Background(), []Rule{rule}, benignCorpus())
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if verdicts[0].Passed || !strings.Contains(verdicts[0].Reason, "health check") {
		t.Fatalf("unhealthy service must fail the gate: %+v", verdicts[0])
	}
}

func TestValidateRequiresCorpus(t *testing.T) {
	_, err := (&Validator{}).Validate(context.Background(), nil, nil)
	if err == nil {
		t.Fatal("shadow validation without a corpus must fail")
	}
}

func TestLoadCorpusJSONL(t *testing.T) {
	raw := `{"method":"GET","url":"/a?x=1"}

{"method":"POST","url":"/b","body":"x=1"}`
	c, err := LoadCorpusJSONL(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadCorpusJSONL: %v", err)
	}
	if len(c.Requests) != 2 {
		t.Fatalf("want 2 requests (blank lines skipped), got %d", len(c.Requests))
	}
	if c.Requests[1].Body != "x=1" {
		t.Fatalf("body lost: %+v", c.Requests[1])
	}
}

func TestLoadCorpusJSONLFailsOnMalformedLine(t *testing.T) {
	raw := "{\"method\":\"GET\",\"url\":\"/a\"}\n{not json}"
	_, err := LoadCorpusJSONL(strings.NewReader(raw))
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("malformed corpus must fail with the line number, got %v", err)
	}
}

func TestLoadCorpusHAR(t *testing.T) {
	raw := `{"log":{"entries":[
	  {"request":{"method":"GET","url":"https://a.example.com/x?y=1","headers":[{"name":"Accept","value":"text/html"}]}},
	  {"request":{"method":"POST","url":"https://a.example.com/y","headers":[],"postData":{"text":"a=1"}}}
	]}}`
	c, err := LoadCorpusHAR(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("LoadCorpusHAR: %v", err)
	}
	if len(c.Requests) != 2 {
		t.Fatalf("want 2 requests, got %d", len(c.Requests))
	}
	if c.Requests[0].Header("accept") != "text/html" {
		t.Fatalf("header lookup should be case-insensitive: %+v", c.Requests[0].Headers)
	}
	if c.Requests[1].Body != "a=1" {
		t.Fatalf("postData lost: %+v", c.Requests[1])
	}
}
