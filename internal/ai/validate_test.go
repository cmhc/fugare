package ai

import (
	"encoding/json"
	"testing"

	"github.com/fugare/fugare/internal/protocol"
)

func TestParseRuleInputValidationMessages(t *testing.T) {
	valid := map[string]any{
		"id":                  "rule-1",
		"name":                "ssh brute force",
		"enabled":             true,
		"version":             1,
		"parser":              "sshd",
		"conditions":          []map[string]any{{"field": "event", "operator": "eq", "value": "ssh_failed_password"}},
		"threshold":           5,
		"window_seconds":      60,
		"ban_seconds":         600,
		"scope":               "global",
		"max_bans_per_minute": 10,
	}
	encode := func(t *testing.T, body map[string]any) []byte {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal rule input: %v", err)
		}
		return data
	}

	if _, err := parseRuleInput(encode(t, valid)); err != nil {
		t.Fatalf("parseRuleInput(valid): %v", err)
	}

	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{
			name: "missing condition value",
			mutate: func(b map[string]any) {
				b["conditions"] = []map[string]any{{"field": "event", "operator": "eq"}}
			},
			want: "rule.conditions[0] requires field, operator, and value",
		},
		{
			name: "empty condition list",
			mutate: func(b map[string]any) {
				b["conditions"] = []map[string]any{}
			},
			want: "rule.conditions must not be empty",
		},
		{
			name: "invalid in list",
			mutate: func(b map[string]any) {
				b["conditions"] = []map[string]any{{"field": "user", "operator": "in", "value": "root,,admin"}}
			},
			want: `rule.conditions[0]: condition value for operator "in" must be non-empty comma-separated items`,
		},
		{
			name: "invalid operator",
			mutate: func(b map[string]any) {
				b["conditions"] = []map[string]any{{"field": "event", "operator": "like", "value": "x"}}
			},
			want: `rule.conditions[0]: invalid condition operator "like"`,
		},
		{
			name: "missing parser",
			mutate: func(b map[string]any) {
				delete(b, "parser")
			},
			want: "rule.parser is required",
		},
		{
			name: "unknown field stays strict",
			mutate: func(b map[string]any) {
				b["submit"] = true
			},
			want: `rule: json: unknown field "submit"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := make(map[string]any, len(valid))
			for k, v := range valid {
				body[k] = v
			}
			tc.mutate(body)
			_, err := parseRuleInput(encode(t, body))
			if err == nil {
				t.Fatal("parseRuleInput accepted invalid rule")
			}
			if err.Error() != tc.want {
				t.Fatalf("error = %q, want %q", err.Error(), tc.want)
			}
		})
	}

	// The AI rule parser keeps values verbatim: no trimming and no "in" list
	// normalization.
	raw := encode(t, map[string]any{
		"id":                  "rule-raw",
		"name":                " raw ",
		"enabled":             true,
		"version":             0,
		"parser":              "sshd",
		"conditions":          []map[string]any{{"field": "user", "operator": "in", "value": " root , admin "}},
		"threshold":           5,
		"window_seconds":      60,
		"ban_seconds":         600,
		"scope":               "global",
		"max_bans_per_minute": 10,
	})
	rule, err := parseRuleInput(raw)
	if err != nil {
		t.Fatalf("parseRuleInput(raw): %v", err)
	}
	wantCond := protocol.Condition{Field: "user", Operator: "in", Value: " root , admin "}
	if rule.Name != " raw " || len(rule.Conditions) != 1 || rule.Conditions[0] != wantCond {
		t.Fatalf("parsed rule = %+v, want name preserved and condition %+v", rule, wantCond)
	}
}
