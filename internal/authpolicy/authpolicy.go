// Package authpolicy defines the shared administrator password length policy.
//
// Callers use ValidatePassword and localize the returned sentinel errors into
// their own user-facing messages.
package authpolicy

import (
	"errors"
	"unicode/utf8"
)

const (
	// MinAdminPasswordLength and MaxAdminPasswordLength bound the new
	// administrator password. Lengths are counted in Unicode code points.
	MinAdminPasswordLength = 8
	MaxAdminPasswordLength = 256
)

// Sentinel errors returned by ValidatePassword.
var (
	ErrTooShort = errors.New("authpolicy: administrator password too short")
	ErrTooLong  = errors.New("authpolicy: administrator password too long")
)

// ValidatePassword checks that pw contains between MinAdminPasswordLength and
// MaxAdminPasswordLength Unicode code points, inclusive. It returns nil when
// the password is within bounds, ErrTooShort, or ErrTooLong.
func ValidatePassword(pw string) error {
	n := utf8.RuneCountInString(pw)
	if n < MinAdminPasswordLength {
		return ErrTooShort
	}
	if n > MaxAdminPasswordLength {
		return ErrTooLong
	}
	return nil
}
