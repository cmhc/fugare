package captcha

import (
	"bytes"
	"errors"
	"image/png"
	"strings"
	"testing"
	"time"
)

func TestIssueAndRenderPNG(t *testing.T) {
	m := New(Options{
		Code: func() (string, error) { return "K7M2P", nil },
	})
	ch, err := m.Issue()
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if len(ch.ID) != 32 {
		t.Fatalf("ID length = %d, want 32 hex chars", len(ch.ID))
	}
	if strings.ContainsAny(ch.ID, "ghijklmnopqrstuvwxyz") {
		t.Fatalf("ID %q contains non-hex characters", ch.ID)
	}
	if ch.ExpiresIn != int64(DefaultTTL/time.Second) {
		t.Fatalf("ExpiresIn = %d, want %d", ch.ExpiresIn, int64(DefaultTTL/time.Second))
	}
	if len(ch.ImagePNG) == 0 || !bytes.HasPrefix(ch.ImagePNG, []byte("\x89PNG\r\n\x1a\n")) {
		t.Fatalf("image is not a PNG: %x", ch.ImagePNG)
	}
	img, err := png.Decode(bytes.NewReader(ch.ImagePNG))
	if err != nil {
		t.Fatalf("png.Decode: %v", err)
	}
	bounds := img.Bounds()
	if bounds.Dx() != imageWidth || bounds.Dy() != imageHeight {
		t.Fatalf("image dimensions = %dx%d, want %dx%d", bounds.Dx(), bounds.Dy(), imageWidth, imageHeight)
	}
	if m.Pending() != 1 {
		t.Fatalf("Pending = %d, want 1", m.Pending())
	}
}

func TestVerifySuccessIsOneTimeAndCaseInsensitive(t *testing.T) {
	m := New(Options{
		Code: func() (string, error) { return "K7M2P", nil },
	})
	ch, err := m.Issue()
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if !m.Verify(ch.ID, " k7m2p ") {
		t.Fatal("Verify with lowercase/padded answer = false, want true")
	}
	if m.Verify(ch.ID, "K7M2P") {
		t.Fatal("replayed captcha was accepted a second time")
	}
	if m.Pending() != 0 {
		t.Fatalf("Pending after success = %d, want 0", m.Pending())
	}
}

func TestVerifyWrongAnswersAndAttemptLimit(t *testing.T) {
	m := New(Options{
		MaxAttempts: 3,
		Code:        func() (string, error) { return "ABCDE", nil },
	})
	ch, err := m.Issue()
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if m.Verify(ch.ID, "WRONG") {
		t.Fatal("wrong answer accepted")
	}
	if m.Verify(ch.ID, "") {
		t.Fatal("empty answer accepted")
	}
	// Empty answers are rejected without consuming an attempt, so two more
	// wrong attempts reach MaxAttempts and discard the challenge.
	if m.Verify(ch.ID, "WRONG2") {
		t.Fatal("wrong answer accepted")
	}
	if m.Verify(ch.ID, "WRONG3") {
		t.Fatal("wrong answer accepted")
	}
	if m.Verify(ch.ID, "ABCDE") {
		t.Fatal("challenge was not discarded after MaxAttempts")
	}
	if m.Pending() != 0 {
		t.Fatalf("Pending = %d, want 0 after max attempts", m.Pending())
	}
}

func TestVerifyExpiresChallenge(t *testing.T) {
	now := int64(1_700_000_000_000)
	m := New(Options{
		Now:  func() int64 { return now },
		TTL:  2 * time.Minute,
		Code: func() (string, error) { return "ABCDE", nil },
	})
	ch, err := m.Issue()
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	now += (2 * time.Minute).Milliseconds()
	if m.Verify(ch.ID, "ABCDE") {
		t.Fatal("expired challenge was accepted")
	}
	if m.Pending() != 0 {
		t.Fatalf("Pending after expiry = %d, want 0", m.Pending())
	}
}

func TestUnknownChallengeAndEmptyCode(t *testing.T) {
	m := New(Options{})
	if m.Verify("missing", "ABCDE") {
		t.Fatal("unknown challenge accepted")
	}
	empty := New(Options{Code: func() (string, error) { return "  ", nil }})
	if _, err := empty.Issue(); !errors.Is(err, ErrEmptyCode) {
		t.Fatalf("Issue with empty code error = %v, want ErrEmptyCode", err)
	}
}

func TestDefaultCodeAlphabetAndLength(t *testing.T) {
	m := New(Options{})
	for i := 0; i < 20; i++ {
		code, err := m.code()
		if err != nil {
			t.Fatalf("code: %v", err)
		}
		if len(code) != CodeLength {
			t.Fatalf("code %q length = %d, want %d", code, len(code), CodeLength)
		}
		for _, r := range code {
			if !strings.ContainsRune(codeAlphabet, r) {
				t.Fatalf("code %q contains character %q outside alphabet", code, r)
			}
		}
	}
}
