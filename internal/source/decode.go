package source

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/pathmatch"
)

// Line formats for file sources. "auto" detects Docker json-file and CRI
// container log wrappers per line and leaves every other line unchanged.
const (
	FormatAuto       = "auto"
	FormatRaw        = "raw"
	FormatDockerJSON = "docker-json"
	FormatCRI        = "cri"
)

// maxPartialBytes caps the CRI partial-line assembly buffer so a corrupt or
// truncated stream cannot grow without bound.
const maxPartialBytes = 64 * 1024

// NormalizeFormat validates a configured format name and returns its canonical
// value. An empty string selects "auto".
func NormalizeFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", FormatAuto:
		return FormatAuto, nil
	case FormatRaw:
		return FormatRaw, nil
	case "docker", "docker-json", "json-file":
		return FormatDockerJSON, nil
	case FormatCRI:
		return FormatCRI, nil
	default:
		return "", fmt.Errorf("source: unsupported log format %q", raw)
	}
}

// LineDecoder unwraps container log line envelopes before parsing. It keeps the
// small amount of state needed to assemble CRI partial records.
type LineDecoder struct {
	format  string
	partial []byte
}

func NewLineDecoder(format string) (*LineDecoder, error) {
	canonical, err := NormalizeFormat(format)
	if err != nil {
		return nil, err
	}
	return &LineDecoder{format: canonical}, nil
}

// Reset discards any buffered CRI partial line, for example after a log file
// was rotated or truncated.
func (d *LineDecoder) Reset() {
	d.partial = d.partial[:0]
}

// Decode converts one physical log line into zero or more logical log lines.
// It returns nil for a discarded malformed envelope or when a CRI partial
// record has not been completed yet.
func (d *LineDecoder) Decode(line string) []string {
	switch d.format {
	case FormatRaw:
		return []string{line}
	case FormatDockerJSON:
		lines, ok := decodeDockerJSON(line)
		if !ok {
			return nil
		}
		return lines
	case FormatCRI:
		if rec, ok := parseCRIRecord(line); ok {
			return d.decodeCRIRecord(rec)
		}
		return nil
	default:
		if lines, ok := decodeDockerJSON(line); ok {
			return lines
		}
		if rec, ok := parseCRIRecord(line); ok {
			return d.decodeCRIRecord(rec)
		}
		return []string{line}
	}
}

type dockerJSONLine struct {
	Log *string `json:"log"`
}

// decodeDockerJSON unwraps one Docker json-file log record. The log value may
// contain several lines in a single record, so it is split before returning.
func decodeDockerJSON(line string) ([]string, bool) {
	if !strings.HasPrefix(line, "{") {
		return nil, false
	}
	var rec dockerJSONLine
	if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.Log == nil {
		return nil, false
	}
	return splitLogLines(*rec.Log), true
}

func splitLogLines(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, "\n")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSuffix(part, "\r")
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

type criRecord struct {
	content string
	partial bool
}

// parseCRIRecord parses "<RFC3339Nano> <stdout|stderr> <P|F> <content>".
func parseCRIRecord(line string) (criRecord, bool) {
	i1 := strings.IndexByte(line, ' ')
	if i1 <= 0 {
		return criRecord{}, false
	}
	ts := line[:i1]
	if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
		return criRecord{}, false
	}
	rest := line[i1+1:]
	i2 := strings.IndexByte(rest, ' ')
	if i2 <= 0 {
		return criRecord{}, false
	}
	stream := rest[:i2]
	if stream != "stdout" && stream != "stderr" {
		return criRecord{}, false
	}
	rest = rest[i2+1:]
	i3 := strings.IndexByte(rest, ' ')
	if i3 != 1 {
		return criRecord{}, false
	}
	switch rest[0] {
	case 'P':
		return criRecord{content: rest[i3+1:], partial: true}, true
	case 'F':
		return criRecord{content: rest[i3+1:]}, true
	default:
		return criRecord{}, false
	}
}

func (d *LineDecoder) decodeCRIRecord(rec criRecord) []string {
	if rec.partial {
		if len(d.partial)+len(rec.content) > maxPartialBytes {
			d.Reset()
			return nil
		}
		d.partial = append(d.partial, rec.content...)
		return nil
	}
	if len(d.partial) > 0 {
		rec.content = string(d.partial) + rec.content
		d.Reset()
	}
	return splitLogLines(rec.content)
}

// ExpandPaths returns the files matched by a literal path or glob pattern.
// Missing literal paths yield no matches rather than an error. Directory
// matches are skipped.
func ExpandPaths(pattern string) ([]string, error) {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return nil, nil
	}
	var candidates []string
	if pathmatch.IsGlobPattern(pattern) {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return nil, fmt.Errorf("source: invalid path pattern %q: %w", pattern, err)
		}
		candidates = matches
	} else {
		if _, err := os.Stat(pattern); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			return nil, err
		}
		candidates = []string{pattern}
	}
	out := make([]string, 0, len(candidates))
	for _, path := range candidates {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		out = append(out, path)
	}
	return out, nil
}
