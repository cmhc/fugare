package pathmatch

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidatePathPattern(t *testing.T) {
	valid := []string{"/var/log/nginx/access.log", "/var/log/nginx/*.log", "  /tmp/a?.log  "}
	for _, pattern := range valid {
		if err := ValidatePathPattern(pattern); err != nil {
			t.Errorf("ValidatePathPattern(%q): %v", pattern, err)
		}
	}

	err := ValidatePathPattern("   ")
	if err == nil || err.Error() != "source: path is required" {
		t.Fatalf("ValidatePathPattern(blank) = %v, want source: path is required", err)
	}

	err = ValidatePathPattern("/var/log/[")
	if err == nil {
		t.Fatal("ValidatePathPattern accepted invalid glob")
	}
	if !errors.Is(err, filepath.ErrBadPattern) {
		t.Errorf("ValidatePathPattern invalid glob error %v does not wrap filepath.ErrBadPattern", err)
	}
	want := `source: invalid path pattern "/var/log/[": syntax error in pattern`
	if err.Error() != want {
		t.Errorf("ValidatePathPattern invalid glob = %q, want %q", err.Error(), want)
	}
}

func TestIsExcluded(t *testing.T) {
	dir := t.TempDir()
	literal := filepath.Join(dir, "access.log")
	cases := []struct {
		name     string
		path     string
		patterns []string
		want     bool
	}{
		{name: "no patterns", path: literal, want: false},
		{name: "empty patterns", path: literal, patterns: []string{"", "  "}, want: false},
		{name: "cleaned literal", path: literal, patterns: []string{dir + "//./access.log"}, want: true},
		{name: "glob match", path: literal, patterns: []string{filepath.Join(dir, "*.log")}, want: true},
		{name: "glob no match", path: literal, patterns: []string{filepath.Join(dir, "*.err")}, want: false},
		{name: "invalid pattern ignored", path: literal, patterns: []string{"["}, want: false},
		{name: "invalid then valid", path: literal, patterns: []string{"[", literal}, want: true},
		{name: "uncleaned path", path: dir + "/./access.log", patterns: []string{literal}, want: true},
	}
	for _, tc := range cases {
		if got := IsExcluded(tc.path, tc.patterns); got != tc.want {
			t.Errorf("%s: IsExcluded(%q, %v) = %v, want %v", tc.name, tc.path, tc.patterns, got, tc.want)
		}
	}
}

func TestIsGlobPattern(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{path: "/var/log/nginx/access.log", want: false},
		{path: "/var/log/nginx/*.log", want: true},
		{path: "/var/log/nginx/access?.log", want: true},
		{path: "/var/log/nginx/access[0-9].log", want: true},
	}
	for _, tc := range cases {
		if got := IsGlobPattern(tc.path); got != tc.want {
			t.Errorf("IsGlobPattern(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestValidatePathPatternErrorPrefix(t *testing.T) {
	if err := ValidatePathPattern(""); err == nil || !strings.HasPrefix(err.Error(), "source: ") {
		t.Errorf("blank pattern error = %v, want source: prefix", err)
	}
	if err := ValidatePathPattern("["); err == nil || !strings.HasPrefix(err.Error(), "source: invalid path pattern ") {
		t.Errorf("invalid pattern error = %v, want source: invalid path pattern prefix", err)
	}
}
