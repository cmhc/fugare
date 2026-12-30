// Package pathmatch holds the path and glob pattern rules shared by log source
// configuration, protocol validation and discovery.
package pathmatch

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// ValidatePathPattern reports whether pattern is a valid file path or glob
// pattern.
func ValidatePathPattern(pattern string) error {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return errors.New("source: path is required")
	}
	if _, err := filepath.Match(pattern, ""); err != nil {
		return fmt.Errorf("source: invalid path pattern %q: %w", pattern, err)
	}
	return nil
}

// IsExcluded reports whether path matches any exclude pattern. A pattern
// matches when the cleaned path equals the cleaned pattern or when filepath.Match
// matches the cleaned path. Invalid patterns never match.
func IsExcluded(path string, patterns []string) bool {
	cleaned := filepath.Clean(path)
	for _, raw := range patterns {
		pattern := strings.TrimSpace(raw)
		if pattern == "" {
			continue
		}
		cleanedPattern := filepath.Clean(pattern)
		if cleaned == cleanedPattern {
			return true
		}
		if matched, err := filepath.Match(pattern, cleaned); err == nil && matched {
			return true
		}
		if cleanedPattern != pattern {
			if matched, err := filepath.Match(cleanedPattern, cleaned); err == nil && matched {
				return true
			}
		}
	}
	return false
}

// IsGlobPattern reports whether path contains glob metacharacters.
func IsGlobPattern(path string) bool {
	return strings.ContainsAny(path, "*?[")
}
