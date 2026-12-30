package protocol

import (
	"strings"
	"unicode/utf8"
)

// TruncateUTF8 truncates s to at most maxBytes bytes without splitting a
// UTF-8 sequence. Invalid UTF-8 is replaced first.
func TruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= maxBytes {
		return s
	}
	b := []byte(s)[:maxBytes]
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

// PublicLLMErrorMessage normalizes LLM sentinel wrappers to a single
// "LLM request failed: <detail>" message, truncated to a stable length.
func PublicLLMErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	text := strings.TrimSpace(err.Error())
	for {
		changed := false
		for _, prefix := range []string{
			"ai: LLM request failed: ",
			"ai: LLM request failed",
			"ai: invalid output: ",
			"ai: invalid output",
			"ai: invalid tool call: ",
			"ai: invalid tool call",
			"ai: tool is not allowed: ",
			"ai: tool is not allowed",
		} {
			if rest, ok := strings.CutPrefix(text, prefix); ok {
				text = strings.TrimSpace(rest)
				changed = true
				break
			}
		}
		if !changed {
			break
		}
	}
	if text == "" {
		text = "LLM request failed"
	}
	return "LLM request failed: " + TruncateUTF8(text, 300)
}
