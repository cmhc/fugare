package source

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/fugare/fugare/internal/pathmatch"
)

type logSourceRulesContract struct {
	GlobPatternCases []struct {
		Value  string `json:"value"`
		IsGlob bool   `json:"isGlob"`
	} `json:"globPatternCases"`
	GlobCases []struct {
		Pattern string `json:"pattern"`
		Name    string `json:"name"`
		Matches bool   `json:"matches"`
	} `json:"globCases"`
	ExcludeCases []struct {
		Path     string   `json:"path"`
		Patterns []string `json:"patterns"`
		Excluded bool     `json:"excluded"`
	} `json:"excludeCases"`
}

type logSourceRulesContractFile struct {
	LogSources logSourceRulesContract `json:"logSources"`
}

func loadLogSourceRulesContract(t *testing.T) logSourceRulesContract {
	t.Helper()
	data, err := os.ReadFile("../../contracts/go-js-contract.json")
	if err != nil {
		t.Fatalf("read shared contract: %v", err)
	}
	var contract logSourceRulesContractFile
	if err := json.Unmarshal(data, &contract); err != nil {
		t.Fatalf("decode shared contract: %v", err)
	}
	if len(contract.LogSources.GlobCases) == 0 || len(contract.LogSources.ExcludeCases) == 0 {
		t.Fatal("shared contract has no log source glob/exclude cases")
	}
	return contract.LogSources
}

func TestLogSourcePathRulesContract(t *testing.T) {
	contract := loadLogSourceRulesContract(t)

	for _, tc := range contract.GlobPatternCases {
		if got := pathmatch.IsGlobPattern(tc.Value); got != tc.IsGlob {
			t.Errorf("IsGlobPattern(%q) = %v, want %v", tc.Value, got, tc.IsGlob)
		}
		if err := pathmatch.ValidatePathPattern(tc.Value); err != nil {
			t.Errorf("ValidatePathPattern(%q): %v", tc.Value, err)
		}
	}
	if err := pathmatch.ValidatePathPattern("/var/log/["); err == nil {
		t.Fatal("ValidatePathPattern accepted invalid glob")
	}
	if err := pathmatch.ValidatePathPattern("  "); err == nil {
		t.Fatal("ValidatePathPattern accepted empty path")
	}

	for _, tc := range contract.GlobCases {
		if err := pathmatch.ValidatePathPattern(tc.Pattern); err != nil {
			t.Errorf("glob case pattern %q rejected: %v", tc.Pattern, err)
			continue
		}
		matched, err := filepath.Match(tc.Pattern, tc.Name)
		if err != nil {
			t.Errorf("filepath.Match(%q, %q): %v", tc.Pattern, tc.Name, err)
			continue
		}
		if matched != tc.Matches {
			t.Errorf("filepath.Match(%q, %q) = %v, want %v", tc.Pattern, tc.Name, matched, tc.Matches)
		}
	}

	for _, tc := range contract.ExcludeCases {
		if got := pathmatch.IsExcluded(tc.Path, tc.Patterns); got != tc.Excluded {
			t.Errorf("IsExcluded(%q, %v) = %v, want %v", tc.Path, tc.Patterns, got, tc.Excluded)
		}
	}
}
