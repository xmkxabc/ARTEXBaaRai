package virtualpatch

import (
	"strings"
	"testing"
)

func TestModSecuritySingleCondition(t *testing.T) {
	rule := Rule{
		ID:        "abc123",
		Name:      "xss on /comment",
		VulnClass: "xss",
		Action:    ActionBlock,
		Status:    StatusActive,
		Conditions: []Condition{
			{Field: ArgPrefix + "body", Op: OpContains, Value: "<script"},
		},
	}
	out, err := ModSecurityRules([]Rule{rule}, 900001)
	if err != nil {
		t.Fatalf("ModSecurityRules: %v", err)
	}
	if !strings.Contains(out, "SecRule ARGS:body \"@contains <script\"") {
		t.Fatalf("unexpected target/operator: %s", out)
	}
	if !strings.Contains(out, "id:900001") || !strings.Contains(out, "phase:2") {
		t.Fatalf("missing id/phase: %s", out)
	}
	if !strings.Contains(out, "deny,status:403,log") {
		t.Fatalf("block action must deny: %s", out)
	}
	if strings.Contains(out, "chain") {
		t.Fatalf("single-condition rule must not chain: %s", out)
	}
	if !strings.Contains(out, "t:lowercase") {
		t.Fatalf("case-insensitive condition must lowercase: %s", out)
	}
}

func TestModSecurityChainsConditions(t *testing.T) {
	rule := Rule{
		ID:        "def456",
		Name:      "sqli on /search/{n}",
		VulnClass: "sqli",
		Action:    ActionBlock,
		Conditions: []Condition{
			{Field: FieldPath, Op: OpRegex, Value: `^/search/[^/]+$`, CaseSensitive: true},
			{Field: FieldMethod, Op: OpEquals, Value: "GET", CaseSensitive: true},
			{Field: ArgPrefix + "q", Op: OpContains, Value: "union select"},
		},
	}
	out, err := ModSecurityRules([]Rule{rule}, 100)
	if err != nil {
		t.Fatalf("ModSecurityRules: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 5 {
		t.Fatalf("want header + comment + 3 rules, got %d lines:\n%s", len(lines), out)
	}
	first := lines[2]
	if !strings.Contains(first, "id:100") || !strings.Contains(first, "chain") || !strings.Contains(first, "REQUEST_FILENAME") {
		t.Fatalf("first rule of a chain must carry id, chain and the target: %s", first)
	}
	if !strings.Contains(first, "t:urlDecodeUni") || strings.Contains(first, "t:lowercase") {
		t.Fatalf("case-sensitive condition must not lowercase: %s", first)
	}
	for _, chained := range lines[3:] {
		if strings.Contains(chained, "id:") || strings.Contains(chained, "deny") {
			t.Fatalf("chained rule must not repeat id or the disruptive action: %s", chained)
		}
		if !strings.HasPrefix(chained, "    SecRule ") {
			t.Fatalf("chained rule must be indented: %q", chained)
		}
	}
}

func TestModSecurityEscapesMetadataAndRejectsNewlines(t *testing.T) {
	rule := Rule{
		ID:        "ghi789",
		Name:      "sqli on /a'b",
		VulnClass: "sqli",
		Action:    ActionLog,
		Conditions: []Condition{
			{Field: ArgPrefix + "q", Op: OpContains, Value: `say "hi"`},
		},
	}
	out, err := ModSecurityRules([]Rule{rule}, 1)
	if err != nil {
		t.Fatalf("ModSecurityRules: %v", err)
	}
	if !strings.Contains(out, `msg:'sqli on /a\'b [ghi789]'`) {
		t.Fatalf("single quote in metadata must be escaped: %s", out)
	}
	if !strings.Contains(out, `@contains say \"hi\"`) {
		t.Fatalf("double quote in operator value must be escaped: %s", out)
	}
	if !strings.Contains(out, "pass,log") {
		t.Fatalf("log action must not deny: %s", out)
	}

	bad := Rule{
		ID:         "jkl",
		Action:     ActionBlock,
		Conditions: []Condition{{Field: FieldPath, Op: OpEquals, Value: "/a\nb", CaseSensitive: true}},
	}
	if _, err := ModSecurityRules([]Rule{bad}, 1); err == nil {
		t.Fatal("a value containing a newline must be refused")
	}
}
