package protocol

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateUTF8(t *testing.T) {
	if got := TruncateUTF8("hello", 0); got != "" {
		t.Fatalf("TruncateUTF8 maxBytes=0 = %q, want empty", got)
	}
	long := strings.Repeat("é", 100)
	got := TruncateUTF8(long, 3)
	if len(got) > 3 || !utf8.ValidString(got) {
		t.Fatalf("TruncateUTF8 produced invalid result %q", got)
	}
	invalid := TruncateUTF8("a\xffb", 10)
	if !utf8.ValidString(invalid) {
		t.Fatalf("TruncateUTF8 kept invalid UTF-8: %q", invalid)
	}
}

func TestPublicLLMErrorMessage(t *testing.T) {
	if got := PublicLLMErrorMessage(nil); got != "" {
		t.Fatalf("PublicLLMErrorMessage(nil) = %q, want empty", got)
	}
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"plain detail", errors.New("provider down"), "LLM request failed: provider down"},
		{"nested sentinels", errors.New("ai: LLM request failed: ai: invalid output: ai: bad json"), "LLM request failed: ai: bad json"},
		{"only sentinel", errors.New("ai: LLM request failed"), "LLM request failed: LLM request failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := PublicLLMErrorMessage(tc.err); got != tc.want {
				t.Fatalf("PublicLLMErrorMessage = %q, want %q", got, tc.want)
			}
		})
	}
	long := "ai: LLM request failed: " + strings.Repeat("x", 400)
	got := PublicLLMErrorMessage(errors.New(long))
	if !strings.HasPrefix(got, "LLM request failed: ") || len(got) > len("LLM request failed: ")+300 {
		t.Fatalf("long PublicLLMErrorMessage = %q", got)
	}
}
