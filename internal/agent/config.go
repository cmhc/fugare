package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/enforcer"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/source"
)

// FileConfig is the decoded agent.json configuration file. Zero values select
// the documented defaults; LoadConfig validates required fields and
// normalizes optional ones.
type FileConfig struct {
	CenterURL      string            `json:"center_url"`
	TokenFile      string            `json:"token_file"`
	DBPath         string            `json:"db_path"`
	Enforcer       string            `json:"enforcer"`
	Sources        []SourceConfig    `json:"sources"`
	LocalWhitelist []string          `json:"local_whitelist"`
	NginxDetect    NginxDetectConfig `json:"nginx_detect"`
}

// NginxDetectConfig configures periodic nginx log path detection.
type NginxDetectConfig struct {
	// Enabled defaults to true when omitted.
	Enabled           *bool `json:"enabled"`
	IntervalSeconds   int   `json:"interval_seconds"`
	ScanContainerLogs bool  `json:"scan_container_logs"`
}

const (
	defaultNginxDetectIntervalSeconds = 300
	minNginxDetectIntervalSeconds     = 10
	maxNginxDetectIntervalSeconds     = 86400
)

// IsEnabled reports whether nginx log detection is enabled. It defaults to
// true when enabled is omitted.
func (c NginxDetectConfig) IsEnabled() bool {
	return c.Enabled == nil || *c.Enabled
}

// Interval returns the configured detection interval, defaulting to 300s.
func (c NginxDetectConfig) Interval() time.Duration {
	seconds := c.IntervalSeconds
	if seconds <= 0 {
		seconds = defaultNginxDetectIntervalSeconds
	}
	return time.Duration(seconds) * time.Second
}

// SourceConfig is one agent.json log source entry.
type SourceConfig struct {
	Type          string   `json:"type"`
	Path          string   `json:"path"`
	Unit          string   `json:"unit"`
	Exclude       []string `json:"exclude"`
	FromBeginning bool     `json:"from_beginning"`
	Format        string   `json:"format"`
}

// LoadConfig reads, decodes and normalizes an agent.json configuration file.
// Source entries are validated through BuildSourceDescriptors so the local
// and center-managed rule sets share protocol.LogSource.Validate.
func LoadConfig(path string) (FileConfig, error) {
	var cfg FileConfig
	if strings.TrimSpace(path) == "" {
		return cfg, errors.New("config path is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %q: %w", path, err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("decode config %q: %w", path, err)
	}
	if strings.TrimSpace(cfg.CenterURL) == "" {
		return cfg, errors.New("config center_url is required")
	}
	if strings.TrimSpace(cfg.TokenFile) == "" {
		return cfg, errors.New("config token_file is required")
	}
	if strings.TrimSpace(cfg.DBPath) == "" {
		return cfg, errors.New("config db_path is required")
	}
	if err := protocol.ValidateWhitelist(cfg.LocalWhitelist); err != nil {
		return cfg, fmt.Errorf("config local_whitelist: %w", err)
	}
	if cfg.NginxDetect.IntervalSeconds != 0 &&
		(cfg.NginxDetect.IntervalSeconds < minNginxDetectIntervalSeconds || cfg.NginxDetect.IntervalSeconds > maxNginxDetectIntervalSeconds) {
		return cfg, fmt.Errorf("config nginx_detect.interval_seconds must be 0 (default %d) or between %d and %d",
			defaultNginxDetectIntervalSeconds, minNginxDetectIntervalSeconds, maxNginxDetectIntervalSeconds)
	}
	if strings.TrimSpace(cfg.Enforcer) == "" {
		cfg.Enforcer = enforcer.ModeAuto
	}
	for i := range cfg.Sources {
		normalized, err := normalizeSourceConfig(cfg.Sources[i])
		if err != nil {
			return cfg, fmt.Errorf("config sources[%d]: %w", i, err)
		}
		cfg.Sources[i] = normalized
	}
	if _, err := BuildSourceDescriptors(cfg.Sources); err != nil {
		return cfg, fmt.Errorf("config %w", err)
	}
	return cfg, nil
}

// normalizeSourceConfig infers an omitted source type and normalizes the
// file format alias. Structural validation is left to
// protocol.LogSource.Validate.
func normalizeSourceConfig(sc SourceConfig) (SourceConfig, error) {
	typ := strings.ToLower(strings.TrimSpace(sc.Type))
	if typ == "" {
		if strings.TrimSpace(sc.Path) != "" {
			typ = protocol.LogSourceTypeFile
		} else {
			typ = protocol.LogSourceTypeJournald
		}
	}
	sc.Type = typ
	switch typ {
	case protocol.LogSourceTypeFile:
		format, err := source.NormalizeFormat(sc.Format)
		if err != nil {
			return sc, err
		}
		sc.Format = format
	case protocol.LogSourceTypeJournald:
		// Journald sources do not use a format; whitespace-only values were
		// ignored before format validation moved into the descriptor.
		sc.Format = strings.TrimSpace(sc.Format)
	}
	return sc, nil
}

// BuildSourceDescriptors converts agent.json sources into the single protocol
// descriptor list that drives runtime source construction, reporting, dryrun
// and nginx detection. Local descriptors use the base provider rules, so any
// path pattern is allowed; center-managed descriptors are checked separately
// with protocol.LogSource.ValidateManaged.
func BuildSourceDescriptors(cfgs []SourceConfig) ([]protocol.LogSource, error) {
	descriptors := make([]protocol.LogSource, 0, len(cfgs))
	for i, raw := range cfgs {
		sc, err := normalizeSourceConfig(raw)
		if err != nil {
			return nil, fmt.Errorf("source %d: %w", i, err)
		}
		desc := protocol.LogSource{
			Type:    sc.Type,
			Exclude: append([]string(nil), sc.Exclude...),
		}
		switch sc.Type {
		case protocol.LogSourceTypeFile:
			desc.Path = sc.Path
			desc.Format = sc.Format
		case protocol.LogSourceTypeJournald:
			desc.Unit = sc.Unit
			desc.Format = sc.Format
		}
		if err := desc.Validate(); err != nil {
			return nil, fmt.Errorf("source %d: %w", i, err)
		}
		descriptors = append(descriptors, desc)
	}
	return descriptors, nil
}
