package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fugare/fugare/internal/engine"
	"github.com/fugare/fugare/internal/pathmatch"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/source"
)

// DryrunSource describes one file or glob log source read by dryrun requests.
type DryrunSource struct {
	Path    string
	Format  string
	Exclude []string
}

// Dryrun replays req.Rule over the most recent local file log lines without
// changing runtime, engine, breaker or enforcer state.
func (r *Runtime) Dryrun(ctx context.Context, req protocol.DryrunRequest) (protocol.DryrunResult, error) {
	if err := req.Validate(); err != nil {
		return protocol.DryrunResult{}, err
	}
	maxLines := req.MaxLines
	if maxLines <= 0 || maxLines > protocol.MaxDryrunLines {
		maxLines = protocol.MaxDryrunLines
	}
	sources := r.dryrunSources()
	if sources == nil {
		sources = []DryrunSource{}
	}
	lines, err := readRecentLogSources(sources, maxLines, r.cfg.DryrunMaxBytes)
	if err != nil {
		return protocol.DryrunResult{}, err
	}
	replay := engine.ReplayRule(req.Rule, lines, engine.ReplayOptions{
		MaxLines: maxLines,
		TS:       r.nowMS(),
	})
	samples := replay.Samples
	if samples == nil {
		samples = []protocol.Evidence{}
	}
	ips := replay.SampleIPs
	if ips == nil {
		ips = []string{}
	}
	return protocol.DryrunResult{
		RequestID:    req.RequestID,
		DraftID:      req.DraftID,
		ScannedLines: replay.ScannedLines,
		MatchCount:   replay.MatchCount,
		SampleIPs:    ips,
		Samples:      samples,
	}, nil
}

// readRecentLogLines returns at most maxLines complete lines from the tails of
// raw paths, reading at most maxBytes from the tail of each file and trimming
// the combined result from the front so it also fits within maxBytes.
func readRecentLogLines(paths []string, maxLines int, maxBytes int64) ([]string, error) {
	sources := make([]DryrunSource, 0, len(paths))
	for _, path := range paths {
		sources = append(sources, DryrunSource{Path: path, Format: source.FormatRaw})
	}
	return readRecentLogSources(sources, maxLines, maxBytes)
}

// readRecentLogSources expands glob paths, unwraps configured container log
// formats, and returns at most maxLines recent lines bounded by maxBytes.
func readRecentLogSources(sources []DryrunSource, maxLines int, maxBytes int64) ([]string, error) {
	if maxLines <= 0 || maxLines > protocol.MaxDryrunLines {
		maxLines = protocol.MaxDryrunLines
	}
	if maxBytes <= 0 {
		maxBytes = DefaultDryrunMaxBytes
	}
	lines := make([]string, 0)
	for _, src := range sources {
		pattern := strings.TrimSpace(src.Path)
		if pattern == "" {
			continue
		}
		if pathmatch.IsExcluded(pattern, src.Exclude) {
			continue
		}
		decoder, err := source.NewLineDecoder(src.Format)
		if err != nil {
			return nil, fmt.Errorf("agent: dryrun log %q: %w", pattern, err)
		}
		paths, err := source.ExpandPaths(pattern)
		if err != nil {
			return nil, fmt.Errorf("agent: expand dryrun log %q: %w", pattern, err)
		}
		for _, path := range paths {
			if pathmatch.IsExcluded(path, src.Exclude) {
				continue
			}
			f, err := os.Open(path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return nil, fmt.Errorf("agent: open dryrun log %q: %w", path, err)
			}
			info, err := f.Stat()
			if err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("agent: stat dryrun log %q: %w", path, err)
			}
			size := info.Size()
			start := int64(0)
			if size > maxBytes {
				start = size - maxBytes
			}
			buf := make([]byte, int(size-start))
			n, readErr := f.ReadAt(buf, start)
			_ = f.Close()
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return nil, fmt.Errorf("agent: read dryrun log %q: %w", path, readErr)
			}
			data := buf[:n]
			if start > 0 {
				idx := bytes.IndexByte(data, '\n')
				if idx < 0 {
					continue
				}
				data = data[idx+1:]
			}
			if len(data) == 0 {
				continue
			}
			decoder.Reset()
			parts := strings.Split(string(data), "\n")
			if len(parts) > 0 && parts[len(parts)-1] == "" {
				parts = parts[:len(parts)-1]
			}
			for _, line := range parts {
				line = strings.TrimSuffix(line, "\r")
				if line == "" {
					continue
				}
				for _, out := range decoder.Decode(line) {
					if out != "" {
						lines = append(lines, out)
					}
				}
			}
		}
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	total := int64(0)
	first := len(lines)
	for i := len(lines) - 1; i >= 0; i-- {
		lineBytes := int64(len(lines[i])) + 1
		if total+lineBytes > maxBytes {
			break
		}
		total += lineBytes
		first = i
	}
	lines = lines[first:]
	if lines == nil {
		lines = []string{}
	}
	return lines, nil
}
