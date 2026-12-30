package authpolicy

import (
	"errors"
	"strings"
	"testing"
)

func TestValidatePasswordBounds(t *testing.T) {
	if MinAdminPasswordLength != 8 || MaxAdminPasswordLength != 256 {
		t.Fatalf("password bounds = %d..%d, want 8..256", MinAdminPasswordLength, MaxAdminPasswordLength)
	}
	cases := []struct {
		name string
		pw   string
		want error
	}{
		{name: "empty", pw: "", want: ErrTooShort},
		{name: "below minimum", pw: strings.Repeat("a", 7), want: ErrTooShort},
		{name: "minimum", pw: strings.Repeat("a", 8), want: nil},
		{name: "maximum", pw: strings.Repeat("a", 256), want: nil},
		{name: "above maximum", pw: strings.Repeat("a", 257), want: ErrTooLong},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePassword(tc.pw)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ValidatePassword(%d chars) = %v, want %v", len(tc.pw), err, tc.want)
			}
		})
	}
}

func TestValidatePasswordCountsUnicodeCodePoints(t *testing.T) {
	// 256 three-byte runes are 768 bytes but only 256 code points, so byte
	// counting would reject a password the policy must accept.
	maxUnicode := strings.Repeat("密", 256)
	if len([]byte(maxUnicode)) <= MaxAdminPasswordLength {
		t.Fatalf("test input bytes = %d, want more than %d to prove byte vs rune counting", len([]byte(maxUnicode)), MaxAdminPasswordLength)
	}
	if err := ValidatePassword(strings.Repeat("密", 8)); err != nil {
		t.Fatalf("ValidatePassword(8 code points) = %v, want nil", err)
	}
	if err := ValidatePassword(strings.Repeat("密", 7)); !errors.Is(err, ErrTooShort) {
		t.Fatalf("ValidatePassword(7 code points) = %v, want ErrTooShort", err)
	}
	if err := ValidatePassword(maxUnicode); err != nil {
		t.Fatalf("ValidatePassword(256 code points, %d bytes) = %v, want nil", len([]byte(maxUnicode)), err)
	}
	if err := ValidatePassword(strings.Repeat("密", 257)); !errors.Is(err, ErrTooLong) {
		t.Fatalf("ValidatePassword(257 code points) = %v, want ErrTooLong", err)
	}
}
