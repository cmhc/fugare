package rulewire

import (
	"errors"
	"reflect"
	"testing"

	"github.com/fugare/fugare/internal/protocol"
)

func testStrPtr(v string) *string { return &v }

func TestStringOrEmpty(t *testing.T) {
	if got := StringOrEmpty(nil); got != "" {
		t.Fatalf("StringOrEmpty(nil) = %q, want empty", got)
	}
	empty := ""
	if got := StringOrEmpty(&empty); got != "" {
		t.Fatalf("StringOrEmpty(&\"\") = %q, want empty", got)
	}
	value := " value "
	if got := StringOrEmpty(&value); got != value {
		t.Fatalf("StringOrEmpty(%q) = %q", value, got)
	}
}

func TestNormalizeConditionNilFields(t *testing.T) {
	cond, err := NormalizeCondition(ConditionFields{}, ConditionPolicy{
		TrimField:    true,
		TrimOperator: true,
		TrimValue:    true,
		NormalizeIn:  true,
	})
	if err != nil {
		t.Fatalf("NormalizeCondition: %v", err)
	}
	want := protocol.Condition{}
	if cond != want {
		t.Fatalf("condition = %+v, want %+v", cond, want)
	}
}

func TestNormalizeConditionTrimPolicies(t *testing.T) {
	fields := ConditionFields{
		Field:    testStrPtr(" field "),
		Operator: testStrPtr(" eq "),
		Value:    testStrPtr(" value "),
	}
	cases := []struct {
		name   string
		policy ConditionPolicy
		want   protocol.Condition
	}{
		{
			name:   "no trimming",
			policy: ConditionPolicy{},
			want:   protocol.Condition{Field: " field ", Operator: " eq ", Value: " value "},
		},
		{
			name:   "trim field only",
			policy: ConditionPolicy{TrimField: true},
			want:   protocol.Condition{Field: "field", Operator: " eq ", Value: " value "},
		},
		{
			name:   "trim operator only",
			policy: ConditionPolicy{TrimOperator: true},
			want:   protocol.Condition{Field: " field ", Operator: "eq", Value: " value "},
		},
		{
			name:   "trim value only",
			policy: ConditionPolicy{TrimValue: true},
			want:   protocol.Condition{Field: " field ", Operator: " eq ", Value: "value"},
		},
		{
			name:   "trim all",
			policy: ConditionPolicy{TrimField: true, TrimOperator: true, TrimValue: true},
			want:   protocol.Condition{Field: "field", Operator: "eq", Value: "value"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeCondition(fields, tc.policy)
			if err != nil {
				t.Fatalf("NormalizeCondition: %v", err)
			}
			if got != tc.want {
				t.Fatalf("condition = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestNormalizeConditionInList(t *testing.T) {
	fields := ConditionFields{
		Field:    testStrPtr(" user "),
		Operator: testStrPtr("in"),
		Value:    testStrPtr(" root , admin ,"),
	}

	// An empty item is reported through the sentinel when normalization runs.
	_, err := NormalizeCondition(fields, ConditionPolicy{
		TrimField:    true,
		TrimOperator: true,
		TrimValue:    true,
		NormalizeIn:  true,
	})
	if !errors.Is(err, ErrEmptyInListItem) {
		t.Fatalf("NormalizeCondition error = %v, want ErrEmptyInListItem", err)
	}

	valid := ConditionFields{
		Field:    testStrPtr(" user "),
		Operator: testStrPtr(" in "),
		Value:    testStrPtr(" root , admin "),
	}
	got, err := NormalizeCondition(valid, ConditionPolicy{
		TrimField:    true,
		TrimOperator: true,
		TrimValue:    true,
		NormalizeIn:  true,
	})
	if err != nil {
		t.Fatalf("NormalizeCondition: %v", err)
	}
	want := protocol.Condition{Field: "user", Operator: "in", Value: "root,admin"}
	if got != want {
		t.Fatalf("normalized condition = %+v, want %+v", got, want)
	}

	// NormalizeIn only applies to the exact "in" operator after trimming.
	otherOp := ConditionFields{
		Field:    testStrPtr("field"),
		Operator: testStrPtr("eq"),
		Value:    testStrPtr(" a , b "),
	}
	got, err = NormalizeCondition(otherOp, ConditionPolicy{TrimValue: true, NormalizeIn: true})
	if err != nil {
		t.Fatalf("NormalizeCondition(eq): %v", err)
	}
	if want := (protocol.Condition{Field: "field", Operator: "eq", Value: "a , b"}); got != want {
		t.Fatalf("eq condition = %+v, want %+v", got, want)
	}

	// Without operator trimming the operator is not "in" and is not normalized.
	spacedOp := ConditionFields{
		Field:    testStrPtr("field"),
		Operator: testStrPtr(" in "),
		Value:    testStrPtr(" a , b "),
	}
	got, err = NormalizeCondition(spacedOp, ConditionPolicy{TrimValue: true, NormalizeIn: true})
	if err != nil {
		t.Fatalf("NormalizeCondition(spaced in): %v", err)
	}
	if want := (protocol.Condition{Field: "field", Operator: " in ", Value: "a , b"}); got != want {
		t.Fatalf("spaced in condition = %+v, want %+v", got, want)
	}

	// With NormalizeIn=false the raw comma-separated value is preserved.
	unnormalized := ConditionFields{
		Field:    testStrPtr(" field "),
		Operator: testStrPtr("in"),
		Value:    testStrPtr("root,,admin"),
	}
	got, err = NormalizeCondition(unnormalized, ConditionPolicy{TrimField: true, TrimOperator: true})
	if err != nil {
		t.Fatalf("NormalizeCondition(no in normalization): %v", err)
	}
	if want := (protocol.Condition{Field: "field", Operator: "in", Value: "root,,admin"}); got != want {
		t.Fatalf("unnormalized condition = %+v, want %+v", got, want)
	}
}

func TestNormalizeConditionInEmptyValueReturnsSentinel(t *testing.T) {
	for _, value := range []string{"", " ", ",", "a,", ",a", "a,,b"} {
		_, err := NormalizeCondition(ConditionFields{
			Field:    testStrPtr("user"),
			Operator: testStrPtr("in"),
			Value:    testStrPtr(value),
		}, ConditionPolicy{NormalizeIn: true})
		if !errors.Is(err, ErrEmptyInListItem) {
			t.Fatalf("NormalizeCondition(value=%q) error = %v, want ErrEmptyInListItem", value, err)
		}
	}
}

func TestNormalizeConditionsSlices(t *testing.T) {
	got, err := NormalizeConditions(nil, ConditionPolicy{})
	if err != nil {
		t.Fatalf("NormalizeConditions(nil): %v", err)
	}
	if got != nil {
		t.Fatalf("NormalizeConditions(nil) = %#v, want nil", got)
	}

	empty := []ConditionFields{}
	got, err = NormalizeConditions(empty, ConditionPolicy{TrimField: true})
	if err != nil {
		t.Fatalf("NormalizeConditions(empty): %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Fatalf("NormalizeConditions(empty) = %#v, want non-nil empty slice", got)
	}

	input := []ConditionFields{
		{Field: testStrPtr(" event "), Operator: testStrPtr(" eq "), Value: testStrPtr(" ssh_failed_password ")},
		{Field: testStrPtr(" user "), Operator: testStrPtr("in"), Value: testStrPtr(" root , admin ")},
	}
	got, err = NormalizeConditions(input, ConditionPolicy{
		TrimField:    true,
		TrimOperator: true,
		TrimValue:    false,
		NormalizeIn:  false,
	})
	if err != nil {
		t.Fatalf("NormalizeConditions: %v", err)
	}
	want := []protocol.Condition{
		{Field: "event", Operator: "eq", Value: " ssh_failed_password "},
		{Field: "user", Operator: "in", Value: " root , admin "},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("conditions = %+v, want %+v", got, want)
	}

	bad := []ConditionFields{
		{Field: testStrPtr("event"), Operator: testStrPtr("eq"), Value: testStrPtr("value")},
		{Field: testStrPtr("user"), Operator: testStrPtr("in"), Value: testStrPtr("root,")},
	}
	got, err = NormalizeConditions(bad, ConditionPolicy{TrimField: true, TrimOperator: true, NormalizeIn: true})
	if !errors.Is(err, ErrEmptyInListItem) {
		t.Fatalf("NormalizeConditions(empty in item) error = %v, want ErrEmptyInListItem", err)
	}
	if got != nil {
		t.Fatalf("NormalizeConditions(empty in item) = %#v, want nil on error", got)
	}
}

func TestValidateConditionDelegatesToProtocol(t *testing.T) {
	valid := protocol.Condition{Field: "user", Operator: "eq", Value: "root"}
	if err := ValidateCondition(valid); err != nil {
		t.Fatalf("ValidateCondition(valid) = %v", err)
	}

	cases := []protocol.Condition{
		{Field: " ", Operator: "eq", Value: "root"},
		{Field: "user", Operator: "like", Value: "root"},
		{Field: "user", Operator: "eq", Value: ""},
		{Field: "user", Operator: "in", Value: "root,"},
	}
	for _, cond := range cases {
		got := ValidateCondition(cond)
		want := cond.Validate()
		if got == nil || want == nil {
			t.Fatalf("ValidateCondition(%+v) = %v, protocol = %v", cond, got, want)
		}
		if got.Error() != want.Error() {
			t.Fatalf("ValidateCondition(%+v) = %q, want %q", cond, got, want)
		}
		if !protocol.IsValidationError(got) {
			t.Fatalf("ValidateCondition(%+v) error %v is not a protocol validation error", cond, got)
		}
	}
}

func TestValidateRuleDelegatesToProtocol(t *testing.T) {
	valid := protocol.Rule{
		ID:               "rule-1",
		Name:             "ssh brute force",
		Enabled:          true,
		Version:          1,
		Parser:           "sshd",
		Conditions:       []protocol.Condition{{Field: "event", Operator: "eq", Value: "ssh_failed_password"}},
		Threshold:        5,
		WindowSeconds:    60,
		BanSeconds:       600,
		Scope:            "global",
		MaxBansPerMinute: 10,
	}
	if err := ValidateRule(valid); err != nil {
		t.Fatalf("ValidateRule(valid) = %v", err)
	}

	invalid := []protocol.Rule{
		{},
		func() protocol.Rule { r := valid; r.Conditions = nil; return r }(),
		func() protocol.Rule { r := valid; r.Threshold = 0; return r }(),
		func() protocol.Rule {
			r := valid
			r.Conditions = []protocol.Condition{{Field: "user", Operator: "in", Value: "root,"}}
			return r
		}(),
	}
	for _, rule := range invalid {
		got := ValidateRule(rule)
		want := rule.Validate()
		if got == nil || want == nil {
			t.Fatalf("ValidateRule(%+v) = %v, protocol = %v", rule, got, want)
		}
		if got.Error() != want.Error() {
			t.Fatalf("ValidateRule(%+v) = %q, want %q", rule, got, want)
		}
	}
}
