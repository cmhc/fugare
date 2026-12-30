package protocol

import (
	"fmt"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fugare/fugare/internal/pathmatch"
)

func (n NginxLogInfo) Validate() error {
	path := n.Path
	if strings.TrimSpace(path) == "" {
		return validationErrorf("path is required")
	}
	if len(path) > MaxNginxLogPathBytes {
		return validationErrorf("path exceeds %d bytes", MaxNginxLogPathBytes)
	}
	if !utf8.ValidString(path) {
		return validationErrorf("path must be valid UTF-8")
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return validationErrorf("path must not contain control characters")
		}
	}
	switch n.Origin {
	case NginxLogOriginConfigured, NginxLogOriginConfigFile, NginxLogOriginCommon, NginxLogOriginContainer:
	default:
		return validationErrorf("invalid origin %q", n.Origin)
	}
	switch n.Format {
	case "", "auto", "raw", "docker-json", "cri":
	default:
		return validationErrorf("invalid format %q", n.Format)
	}
	if n.SizeBytes < 0 {
		return validationErrorf("size_bytes must not be negative")
	}
	if n.ModifiedAt < 0 {
		return validationErrorf("modified_at must not be negative")
	}
	if n.SampleMatches < 0 {
		return validationErrorf("sample_matches must not be negative")
	}
	return nil
}

var managedLogSourcePrefixes = []string{
	"/var/log/",
	"/www/wwwlogs/",
	"/var/lib/docker/containers/",
}

type logSourceIdentity struct {
	typ  string
	name string
}

func (s LogSource) identity() logSourceIdentity {
	if s.Type == LogSourceTypeJournald {
		return logSourceIdentity{typ: s.Type, name: s.Unit}
	}
	return logSourceIdentity{typ: s.Type, name: s.Path}
}

// Validate checks one log source using the base rules shared by center,
// agent, and the panel. Local agent.json sources may use any path pattern.
func (s LogSource) Validate() error {
	return s.validate(false)
}

// ValidateManaged checks one center-managed log source. File paths and exclude
// patterns must be clean absolute patterns under an allowed log directory.
func (s LogSource) ValidateManaged() error {
	return s.validate(true)
}

func (s LogSource) validate(managed bool) error {
	switch s.Type {
	case LogSourceTypeFile:
		if s.Unit != "" {
			return validationErrorf("file log source must not set unit")
		}
		if err := validateLogSourcePath("path", s.Path); err != nil {
			return err
		}
		if len(s.Exclude) > 0 {
			if !pathmatch.IsGlobPattern(s.Path) {
				return validationErrorf("exclude is only allowed for glob file sources")
			}
			if len(s.Exclude) > MaxLogSourceExcludes {
				return validationErrorf("exclude has %d entries, max %d", len(s.Exclude), MaxLogSourceExcludes)
			}
			for i, pattern := range s.Exclude {
				if err := validateLogSourcePath(fmt.Sprintf("exclude[%d]", i), pattern); err != nil {
					return err
				}
			}
		}
		switch s.Format {
		case "", "auto", "raw", "docker-json", "cri":
		default:
			return validationErrorf("invalid format %q", s.Format)
		}
		if managed {
			if err := validateManagedLogPath("path", s.Path); err != nil {
				return err
			}
			for i, pattern := range s.Exclude {
				if err := validateManagedLogPath(fmt.Sprintf("exclude[%d]", i), pattern); err != nil {
					return err
				}
			}
		}
		return nil
	case LogSourceTypeJournald:
		if s.Path != "" {
			return validationErrorf("journald log source must not set path")
		}
		if len(s.Exclude) > 0 {
			return validationErrorf("journald log source must not set exclude")
		}
		if err := validateJournaldUnit(s.Unit); err != nil {
			return err
		}
		if s.Format != "" {
			return validationErrorf("journald log source must not set format")
		}
		return nil
	default:
		return validationErrorf("invalid log source type %q", s.Type)
	}
}

func validateLogSourcePath(field, value string) error {
	if strings.TrimSpace(value) == "" {
		return validationErrorf("%s is required", field)
	}
	if len(value) > MaxLogSourcePathBytes {
		return validationErrorf("%s exceeds %d bytes", field, MaxLogSourcePathBytes)
	}
	if !utf8.ValidString(value) {
		return validationErrorf("%s must be valid UTF-8", field)
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return validationErrorf("%s must not contain control characters", field)
		}
	}
	if err := pathmatch.ValidatePathPattern(value); err != nil {
		return validationErrorf("%s: %v", field, err)
	}
	return nil
}

func validateManagedLogPath(field, value string) error {
	if !strings.HasPrefix(value, "/") {
		return validationErrorf("%s must be an absolute path", field)
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "." || segment == ".." {
			return validationErrorf("%s must not contain %q segments", field, segment)
		}
	}
	if path.Clean(value) != value {
		return validationErrorf("%s must be a clean path", field)
	}
	prefix := value
	if idx := strings.IndexAny(value, "*?["); idx >= 0 {
		prefix = value[:idx]
	}
	for _, allowed := range managedLogSourcePrefixes {
		if strings.HasPrefix(prefix, allowed) {
			return nil
		}
	}
	return validationErrorf("%s %q must be under one of %s", field, value, strings.Join(managedLogSourcePrefixes, ", "))
}

func validateJournaldUnit(unit string) error {
	if unit == "" {
		return validationErrorf("journald unit is required")
	}
	if len(unit) > 128 {
		return validationErrorf("journald unit exceeds 128 bytes")
	}
	for i := 0; i < len(unit); i++ {
		c := unit[i]
		alnum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !alnum {
				return validationErrorf("invalid journald unit %q", unit)
			}
			continue
		}
		if !alnum && c != '_' && c != '.' && c != '@' && c != '-' {
			return validationErrorf("invalid journald unit %q", unit)
		}
	}
	return nil
}

func validateLogSourceList(context string, sources []LogSource, managed bool) error {
	if len(sources) > MaxLogSources {
		return validationErrorf("%s has %d sources, max %d", context, len(sources), MaxLogSources)
	}
	seen := make(map[logSourceIdentity]struct{}, len(sources))
	for i, src := range sources {
		var err error
		if managed {
			err = src.ValidateManaged()
		} else {
			err = src.Validate()
		}
		if err != nil {
			return validationErrorf("%s[%d]: %v", context, i, err)
		}
		id := src.identity()
		if _, dup := seen[id]; dup {
			return validationErrorf("%s[%d]: duplicate log source %q", context, i, id.name)
		}
		seen[id] = struct{}{}
	}
	return nil
}

func (c LogSourcesConfig) Validate() error {
	if c.Revision <= 0 {
		return validationErrorf("log_sources revision must be greater than 0")
	}
	return validateLogSourceList("log_sources sources", c.Sources, true)
}

func (s LogSourcesStatus) Validate() error {
	if s.Revision < 0 {
		return validationErrorf("log_sources status revision must not be negative")
	}
	switch s.Status {
	case LogSourcesStatusApplied:
		if s.ErrorCode != "" || s.Error != "" {
			return validationErrorf("log_sources status applied must not set error fields")
		}
		if s.Managed {
			if s.Revision <= 0 {
				return validationErrorf("log_sources status applied with managed=true requires revision greater than 0")
			}
		} else if s.Revision != 0 {
			return validationErrorf("log_sources status applied with managed=false requires revision 0")
		}
	case LogSourcesStatusFailed:
		if s.Revision <= 0 {
			return validationErrorf("log_sources status failed requires revision greater than 0")
		}
		if s.ErrorCode == "" {
			return validationErrorf("log_sources status failed requires error_code")
		}
		if !IsValidErrorCode(s.ErrorCode) {
			return validationErrorf("log_sources status failed error_code %q is not a fixed error code", s.ErrorCode)
		}
		if strings.TrimSpace(s.Error) == "" {
			return validationErrorf("log_sources status failed requires error")
		}
		if len(s.Error) > MaxLogSourceErrorBytes {
			return validationErrorf("log_sources status failed error exceeds %d bytes", MaxLogSourceErrorBytes)
		}
		if !utf8.ValidString(s.Error) {
			return validationErrorf("log_sources status failed error must be valid UTF-8")
		}
		for _, r := range s.Error {
			if unicode.IsControl(r) {
				return validationErrorf("log_sources status failed error must not contain control characters")
			}
		}
	default:
		return validationErrorf("invalid log_sources status %q", s.Status)
	}
	return validateLogSourceList("log_sources status sources", s.Sources, false)
}
