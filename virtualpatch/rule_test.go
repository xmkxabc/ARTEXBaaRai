package virtualpatch

import (
	"strings"
	"testing"
)

func TestRuleValidateRejectsUnusableRules(t *testing.T) {
	cases := []struct {
		name string
		rule Rule
		want string
	}{
		{"no conditions", Rule{Action: ActionBlock}, "at least one condition"},
		{"unknown field", Rule{Action: ActionBlock, Conditions: []Condition{{Field: "cookie", Op: OpContains, Value: "x"}}}, "unknown field"},
		{"unknown operator", Rule{Action: ActionBlock, Conditions: []Condition{{Field: FieldPath, Op: "matches", Value: "x"}}}, "unknown operator"},
		{"missing value", Rule{Action: ActionBlock, Conditions: []Condition{{Field: FieldPath, Op: OpEquals}}}, "requires a value"},
		{"bad regex", Rule{Action: ActionBlock, Conditions: []Condition{{Field: FieldPath, Op: OpRegex, Value: "("}}}, "does not compile"},
		{"unknown action", Rule{Action: "drop", Conditions: []Condition{{Field: FieldPath, Op: OpExists}}}, "unknown action"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.rule.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestFingerprintIsContentIdentity(t *testing.T) {
	base := Rule{
		VulnClass: "sqli",
		Action:    ActionBlock,
		Conditions: []Condition{
			{Field: FieldPath, Op: OpEquals, Value: "/search", CaseSensitive: true},
			{Field: ArgPrefix + "q", Op: OpContains, Value: "union select"},
		},
	}
	same := base
	same.Name = "different name"
	same.Round = 7
	same.Source = "other-sample"
	if base.Fingerprint() != same.Fingerprint() {
		t.Fatal("fingerprint changed for metadata-only differences")
	}

	other := base
	other.Conditions = append([]Condition{}, base.Conditions...)
	other.Conditions[1].Value = "information_schema"
	if base.Fingerprint() == other.Fingerprint() {
		t.Fatal("fingerprint collided for different conditions")
	}

	// A NUL separator must keep field and value boundaries unambiguous.
	split := Rule{VulnClass: "sqli", Action: ActionBlock, Conditions: []Condition{
		{Field: FieldPath, Op: OpEquals, Value: "ab"},
	}}
	joined := Rule{VulnClass: "sqli", Action: ActionBlock, Conditions: []Condition{
		{Field: FieldPath + "a", Op: OpEquals, Value: "b"},
	}}
	if split.Fingerprint() == joined.Fingerprint() {
		t.Fatal("fingerprint collided across a field/value boundary")
	}
}

func TestRuleMatches(t *testing.T) {
	rule := Rule{
		VulnClass: "sqli",
		Action:    ActionBlock,
		Conditions: []Condition{
			{Field: FieldPath, Op: OpRegex, Value: `^/search/[^/]+$`, CaseSensitive: true},
			{Field: FieldMethod, Op: OpEquals, Value: "GET", CaseSensitive: true},
			{Field: ArgPrefix + "q", Op: OpContains, Value: "union select"},
		},
	}
	attack := Request{Method: "GET", URL: "https://shop.example.com/search/42?q=1%20UNION%20SELECT%20username"}
	ok, err := rule.Matches(attack)
	if err != nil || !ok {
		t.Fatalf("attack request should match: ok=%v err=%v", ok, err)
	}

	benign := []Request{
		{Method: "GET", URL: "https://shop.example.com/search/42?q=shoes"},
		{Method: "POST", URL: "https://shop.example.com/search/42?q=union select"},
		{Method: "GET", URL: "https://shop.example.com/cart?q=union select"},
	}
	for _, req := range benign {
		ok, err := rule.Matches(req)
		if err != nil {
			t.Fatalf("unexpected error for %s: %v", req.Describe(), err)
		}
		if ok {
			t.Fatalf("benign request matched: %s", req.Describe())
		}
	}
}

func TestMatchesJSONAndFormArguments(t *testing.T) {
	rule := Rule{Action: ActionBlock, Conditions: []Condition{
		{Field: ArgPrefix + "filter", Op: OpContains, Value: "../"},
	}}
	cases := []Request{
		{Method: "POST", URL: "/api/files", Headers: map[string]string{"Content-Type": "application/json"}, Body: `{"filter":"../../etc/passwd"}`},
		{Method: "POST", URL: "/api/files", Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, Body: "filter=..%2F..%2Fetc"},
		{Method: "GET", URL: "/api/files?filter=../../etc/passwd"},
	}
	for _, req := range cases {
		ok, err := rule.Matches(req)
		if err != nil || !ok {
			t.Fatalf("%s should match: ok=%v err=%v", req.Describe(), ok, err)
		}
	}
	missing := Request{Method: "POST", URL: "/api/files", Headers: map[string]string{"Content-Type": "application/json"}, Body: `{"other":"x"}`}
	ok, err := rule.Matches(missing)
	if err != nil || ok {
		t.Fatalf("absent argument must not match: ok=%v err=%v", ok, err)
	}
}

func TestExistsAndHeaderConditions(t *testing.T) {
	rule := Rule{Action: ActionLog, Conditions: []Condition{
		{Field: HeaderPrefix + "X-Forwarded-For", Op: OpExists},
	}}
	withHeader := Request{Method: "GET", URL: "/", Headers: map[string]string{"x-forwarded-for": "10.0.0.1"}}
	ok, err := rule.Matches(withHeader)
	if err != nil || !ok {
		t.Fatalf("header exists should match: ok=%v err=%v", ok, err)
	}
	ok, err = rule.Matches(Request{Method: "GET", URL: "/"})
	if err != nil || ok {
		t.Fatalf("absent header must not match: ok=%v err=%v", ok, err)
	}
}

func TestRequestPathAndQuery(t *testing.T) {
	cases := []struct {
		url   string
		path  string
		query string
	}{
		{"https://a.example.com/x/y?z=1#frag", "/x/y", "z=1"},
		{"/x/y", "/x/y", ""},
		{"https://a.example.com", "/", ""},
		{"", "", ""},
	}
	for _, tc := range cases {
		req := Request{URL: tc.url}
		if got := req.Path(); got != tc.path {
			t.Fatalf("Path(%q) = %q, want %q", tc.url, got, tc.path)
		}
		if got := req.Query(); got != tc.query {
			t.Fatalf("Query(%q) = %q, want %q", tc.url, got, tc.query)
		}
	}
}
