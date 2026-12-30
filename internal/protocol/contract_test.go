package protocol

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

type logSourcesContract struct {
	ManagedPrefixes []string `json:"managedPrefixes"`
	Limits          struct {
		MaxSources   int `json:"maxSources"`
		MaxExcludes  int `json:"maxExcludes"`
		MaxPathBytes int `json:"maxPathBytes"`
	} `json:"limits"`
	BasePathCases []struct {
		Path  string `json:"path"`
		Valid bool   `json:"valid"`
	} `json:"basePathCases"`
	ManagedPathCases []struct {
		Path  string `json:"path"`
		Valid bool   `json:"valid"`
	} `json:"managedPathCases"`
}

type logSourcesContractFile struct {
	LogSources logSourcesContract `json:"logSources"`
}

func loadLogSourcesContract(t *testing.T) logSourcesContract {
	t.Helper()
	data, err := os.ReadFile("../../contracts/go-js-contract.json")
	if err != nil {
		t.Fatalf("read shared contract: %v", err)
	}
	var contract logSourcesContractFile
	if err := json.Unmarshal(data, &contract); err != nil {
		t.Fatalf("decode shared contract: %v", err)
	}
	if len(contract.LogSources.ManagedPrefixes) == 0 {
		t.Fatal("shared contract has no managed log source prefixes")
	}
	return contract.LogSources
}

func TestLogSourcesContract(t *testing.T) {
	contract := loadLogSourcesContract(t)

	if !reflect.DeepEqual(managedLogSourcePrefixes, contract.ManagedPrefixes) {
		t.Fatalf("managedLogSourcePrefixes = %v, contract = %v", managedLogSourcePrefixes, contract.ManagedPrefixes)
	}
	if MaxLogSources != contract.Limits.MaxSources ||
		MaxLogSourceExcludes != contract.Limits.MaxExcludes ||
		MaxLogSourcePathBytes != contract.Limits.MaxPathBytes {
		t.Fatalf("log source limits differ from contract: got {%d %d %d}, contract %+v",
			MaxLogSources, MaxLogSourceExcludes, MaxLogSourcePathBytes, contract.Limits)
	}

	for _, prefix := range contract.ManagedPrefixes {
		src := LogSource{Type: LogSourceTypeFile, Path: prefix + "example.log"}
		if err := src.ValidateManaged(); err != nil {
			t.Errorf("managed prefix %q rejected for %+v: %v", prefix, src, err)
		}
	}

	for _, tc := range contract.BasePathCases {
		err := validateLogSourcePath("path", tc.Path)
		if (err == nil) != tc.Valid {
			t.Errorf("base path case %q: err = %v, want valid=%v", tc.Path, err, tc.Valid)
		}
	}

	for _, tc := range contract.ManagedPathCases {
		src := LogSource{Type: LogSourceTypeFile, Path: tc.Path}
		err := src.ValidateManaged()
		if (err == nil) != tc.Valid {
			t.Errorf("managed path case %q: err = %v, want valid=%v", tc.Path, err, tc.Valid)
		}
	}
}

func TestLogSourceLimitsContractBehavior(t *testing.T) {
	contract := loadLogSourcesContract(t)

	t.Run("path bytes", func(t *testing.T) {
		maxPath := strings.Repeat("a", contract.Limits.MaxPathBytes)
		if err := validateLogSourcePath("path", maxPath); err != nil {
			t.Fatalf("path at max bytes rejected: %v", err)
		}
		if err := validateLogSourcePath("path", maxPath+"a"); err == nil {
			t.Fatal("path over max bytes accepted")
		}
		managedMax := "/var/log/" + strings.Repeat("a", contract.Limits.MaxPathBytes-len("/var/log/"))
		src := LogSource{Type: LogSourceTypeFile, Path: managedMax}
		if err := src.ValidateManaged(); err != nil {
			t.Fatalf("managed path at max bytes rejected: %v", err)
		}
		src.Path = managedMax + "a"
		if err := src.ValidateManaged(); err == nil {
			t.Fatal("managed path over max bytes accepted")
		}
	})

	t.Run("exclude count", func(t *testing.T) {
		excludes := make([]string, contract.Limits.MaxExcludes)
		for i := range excludes {
			excludes[i] = fmt.Sprintf("/var/log/exclude-%d.log", i)
		}
		src := LogSource{Type: LogSourceTypeFile, Path: "/var/log/*.log", Exclude: excludes}
		if err := src.ValidateManaged(); err != nil {
			t.Fatalf("source with %d excludes rejected: %v", contract.Limits.MaxExcludes, err)
		}
		src.Exclude = append(excludes, "/var/log/extra.log")
		if err := src.ValidateManaged(); err == nil {
			t.Fatalf("source with %d excludes accepted", len(src.Exclude))
		}
	})

	t.Run("source count", func(t *testing.T) {
		makeSources := func(count int) []LogSource {
			sources := make([]LogSource, count)
			for i := range sources {
				sources[i] = LogSource{Type: LogSourceTypeFile, Path: fmt.Sprintf("/var/log/source-%d.log", i)}
			}
			return sources
		}
		config := LogSourcesConfig{Revision: 1, Sources: makeSources(contract.Limits.MaxSources)}
		if err := config.Validate(); err != nil {
			t.Fatalf("config with %d sources rejected: %v", contract.Limits.MaxSources, err)
		}
		config.Sources = makeSources(contract.Limits.MaxSources + 1)
		if err := config.Validate(); err == nil {
			t.Fatalf("config with %d sources accepted", len(config.Sources))
		}
	})
}
