// Package discovery detects nginx access log paths in the local environment
// for the agent to report to fugare-center.
package discovery

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/fugare/fugare/internal/parser"
	"github.com/fugare/fugare/internal/pathmatch"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/source"
)

const (
	defaultMaxEntries     = protocol.MaxReportedNginxLogs
	defaultSampleBytes    = 64 * 1024
	defaultMaxScanBytes   = 4 * 1024 * 1024
	maxConfigFileBytes    = 512 * 1024
	maxConfigFiles        = 128
	maxSampleMatches      = 1000
	maxSampleCacheEntries = 1024
)

// ConfiguredSource is one file or glob source configured in the agent.
type ConfiguredSource struct {
	Path    string
	Format  string
	Exclude []string
}

type CandidateGlob struct {
	Pattern string
	// Format is the line envelope format used to unwrap the file (auto, raw,
	// docker-json, cri).
	Format string
	// Origin is the reported origin constant from protocol.
	Origin string
	// AllowEmpty includes an empty file when its name does not look like an
	// error log.
	AllowEmpty bool
	// MaxFiles bounds the number of matched files inspected for this glob.
	MaxFiles int
}

// Config controls nginx log discovery. Zero limits select defaults; empty
// ConfigFiles or CandidateGlobs disable that detection source (use DefaultConfig
// for the host defaults).
type Config struct {
	ConfigFiles    []string
	CandidateGlobs []CandidateGlob
	MaxEntries     int
	SampleBytes    int64
	// MaxScanBytes bounds the total tail bytes read in one Detect call. Cached
	// unchanged files do not consume this budget.
	MaxScanBytes int64
}

// DefaultConfig returns the lightweight host locations inspected by default.
// Container log locations are appended only when includeContainerLogs is true.
func DefaultConfig(includeContainerLogs bool) Config {
	candidateGlobs := []CandidateGlob{
		{Pattern: "/var/log/nginx/*.log", Format: "auto", Origin: protocol.NginxLogOriginCommon, AllowEmpty: true},
		{Pattern: "/www/wwwlogs/*.log", Format: "auto", Origin: protocol.NginxLogOriginCommon, AllowEmpty: true},
	}
	if includeContainerLogs {
		candidateGlobs = append(candidateGlobs,
			CandidateGlob{Pattern: "/var/lib/docker/containers/*/*-json.log", Format: "auto", Origin: protocol.NginxLogOriginContainer, MaxFiles: 200},
			CandidateGlob{Pattern: "/var/log/containers/*.log", Format: "auto", Origin: protocol.NginxLogOriginContainer, MaxFiles: 200},
			CandidateGlob{Pattern: "/var/log/pods/*/*/*.log", Format: "auto", Origin: protocol.NginxLogOriginContainer, MaxFiles: 200},
		)
	}
	return Config{
		ConfigFiles: []string{
			"/etc/nginx/nginx.conf",
			"/etc/nginx/conf.d/*.conf",
			"/etc/nginx/sites-enabled/*",
			"/www/server/nginx/conf/nginx.conf",
			"/www/server/nginx/conf/vhost/*.conf",
			"/www/server/panel/vhost/nginx/*.conf",
			"/usr/local/nginx/conf/nginx.conf",
			"/usr/local/nginx/conf/vhost/*.conf",
			"/opt/nginx/conf/nginx.conf",
			"/etc/openresty/nginx.conf",
		},
		CandidateGlobs: candidateGlobs,
		MaxEntries:     defaultMaxEntries,
		SampleBytes:    defaultSampleBytes,
		MaxScanBytes:   defaultMaxScanBytes,
	}
}

// Detector scans configured nginx configs, common log directories and
// optionally container log locations. Unchanged file samples are cached by
// size and modification time.
type Detector struct {
	cfg Config

	cacheMu sync.Mutex
	cache   map[string]sampleCacheEntry
}

type sampleCacheEntry struct {
	size    int64
	mtime   int64
	format  string
	matches int
}

func NewDetector(cfg Config) *Detector {
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = defaultMaxEntries
	}
	if cfg.SampleBytes <= 0 {
		cfg.SampleBytes = defaultSampleBytes
	}
	if cfg.MaxScanBytes <= 0 {
		cfg.MaxScanBytes = defaultMaxScanBytes
	}
	return &Detector{cfg: cfg, cache: make(map[string]sampleCacheEntry)}
}

func NewDefaultDetector(includeContainerLogs bool) *Detector {
	return NewDetector(DefaultConfig(includeContainerLogs))
}

type detectedEntry struct {
	info protocol.NginxLogInfo
}

// Detect returns deduplicated nginx log paths found from configured sources,
// nginx config files, common directories and container log locations. It never
// returns nil.
func (d *Detector) Detect(ctx context.Context, configured []ConfiguredSource) []protocol.NginxLogInfo {
	if ctx == nil {
		ctx = context.Background()
	}
	entries := make(map[string]detectedEntry)
	exactTailed := make(map[string]struct{})
	var tailedPatterns []ConfiguredSource
	scanBudget := d.cfg.MaxScanBytes
	var seenFiles []os.FileInfo
	fileSeen := func(path string) bool {
		fi, err := os.Stat(path)
		if err != nil || !fi.Mode().IsRegular() {
			return true
		}
		for _, existing := range seenFiles {
			if os.SameFile(existing, fi) {
				return true
			}
		}
		seenFiles = append(seenFiles, fi)
		return false
	}

	add := func(info protocol.NginxLogInfo, priority int) {
		if info.Path == "" {
			return
		}
		existing, ok := entries[info.Path]
		if !ok {
			entries[info.Path] = detectedEntry{info: info}
			return
		}
		if info.Tailed && !existing.info.Tailed {
			existing.info.Tailed = true
		}
		if priority > originPriority(existing.info.Origin) {
			existing.info.Origin = info.Origin
		}
		if info.Verified && !existing.info.Verified {
			existing.info.Verified = true
		}
		existing.info.SampleMatches += info.SampleMatches
		if info.SizeBytes > existing.info.SizeBytes {
			existing.info.SizeBytes = info.SizeBytes
		}
		if info.ModifiedAt > existing.info.ModifiedAt {
			existing.info.ModifiedAt = info.ModifiedAt
		}
		entries[info.Path] = existing
	}

	// Configured sources are always reported and marked as tailed.
	for _, src := range configured {
		if ctx.Err() != nil {
			break
		}
		path := strings.TrimSpace(src.Path)
		if path == "" {
			continue
		}
		format := normalizeFormat(src.Format)
		if pathmatch.IsExcluded(path, src.Exclude) {
			continue
		}
		matches, err := source.ExpandPaths(path)
		matchedCount := len(matches)
		if err == nil {
			filtered := matches[:0]
			for _, file := range matches {
				if pathmatch.IsExcluded(file, src.Exclude) {
					continue
				}
				filtered = append(filtered, file)
			}
			matches = filtered
		}
		// When a glob had matches but every one is excluded, do not report the
		// raw glob pattern itself as a tailed source. Individual excluded files
		// are still discovered below with tailed=false.
		allMatchesExcluded := err == nil && matchedCount > 0 && len(matches) == 0
		if !allMatchesExcluded {
			tailedPatterns = append(tailedPatterns, ConfiguredSource{Path: path, Exclude: src.Exclude})
		}
		if err != nil || len(matches) == 0 {
			if allMatchesExcluded {
				continue
			}
			add(protocol.NginxLogInfo{
				Path:   path,
				Format: format,
				Origin: protocol.NginxLogOriginConfigured,
				Tailed: true,
			}, originPriority(protocol.NginxLogOriginConfigured))
			continue
		}
		for _, file := range matches {
			if ctx.Err() != nil {
				break
			}
			if fileSeen(file) {
				continue
			}
			info, ok := d.inspect(ctx, file, format, &scanBudget)
			if !ok {
				continue
			}
			if !pathmatch.IsGlobPattern(path) {
				if cleaned := filepath.Clean(file); cleaned != "" {
					exactTailed[cleaned] = struct{}{}
				}
			}
			info.Origin = protocol.NginxLogOriginConfigured
			info.Tailed = true
			add(info, originPriority(info.Origin))
		}
	}
	isTailed := func(path string) bool {
		cleaned := filepath.Clean(path)
		if _, ok := exactTailed[cleaned]; ok {
			return true
		}
		for _, configured := range tailedPatterns {
			if pathmatch.IsExcluded(cleaned, configured.Exclude) {
				continue
			}
			pattern := configured.Path
			if !pathmatch.IsGlobPattern(pattern) {
				if filepath.Clean(pattern) == cleaned {
					return true
				}
				continue
			}
			if matched, err := filepath.Match(pattern, cleaned); err == nil && matched {
				return true
			}
		}
		return false
	}

	for _, path := range d.configAccessLogs(ctx) {
		if ctx.Err() != nil {
			break
		}
		if fileSeen(path) {
			continue
		}
		info, ok := d.inspect(ctx, path, "auto", &scanBudget)
		if !ok {
			continue
		}
		info.Origin = protocol.NginxLogOriginConfigFile
		info.Tailed = isTailed(path)
		add(info, originPriority(info.Origin))
	}

	// Common access-log locations and container logs, verified by parsing a
	// tail sample with the nginx parser.
	for _, spec := range d.cfg.CandidateGlobs {
		if ctx.Err() != nil {
			break
		}
		pattern := strings.TrimSpace(spec.Pattern)
		if pattern == "" {
			continue
		}
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		inspected := 0
		for _, path := range matches {
			if ctx.Err() != nil {
				break
			}
			if spec.MaxFiles > 0 && inspected >= spec.MaxFiles {
				break
			}
			fi, err := os.Stat(path)
			if err != nil || fi.IsDir() {
				continue
			}
			inspected++
			cleaned := filepath.Clean(path)
			if _, exists := entries[cleaned]; exists {
				continue
			}
			if fileSeen(path) {
				continue
			}
			format := normalizeFormat(spec.Format)
			info, ok := d.inspect(ctx, path, format, &scanBudget)
			if !ok {
				continue
			}
			if !info.Verified {
				if !spec.AllowEmpty || looksLikeErrorLog(filepath.Base(path)) || info.SizeBytes != 0 {
					continue
				}
			}
			info.Origin = spec.Origin
			if info.Origin == "" {
				info.Origin = protocol.NginxLogOriginCommon
			}
			info.Tailed = isTailed(info.Path)
			add(info, originPriority(info.Origin))
		}
	}

	out := make([]protocol.NginxLogInfo, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.info)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tailed != out[j].Tailed {
			return out[i].Tailed
		}
		pi, pj := originPriority(out[i].Origin), originPriority(out[j].Origin)
		if pi != pj {
			return pi > pj
		}
		return out[i].Path < out[j].Path
	})
	if len(out) > d.cfg.MaxEntries {
		out = out[:d.cfg.MaxEntries]
	}
	if out == nil {
		out = []protocol.NginxLogInfo{}
	}
	return out
}

func (d *Detector) configAccessLogs(ctx context.Context) []string {
	if len(d.cfg.ConfigFiles) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	var rawPaths []string
	for _, pattern := range d.cfg.ConfigFiles {
		if ctx.Err() != nil {
			break
		}
		files, err := source.ExpandPaths(pattern)
		if err != nil {
			continue
		}
		for _, file := range files {
			d.parseConfigFile(ctx, file, seen, &rawPaths)
		}
	}
	out := make([]string, 0, len(rawPaths))
	added := make(map[string]struct{}, len(rawPaths))
	for _, raw := range rawPaths {
		for _, resolved := range resolveAccessLogPath(raw, "") {
			cleaned := filepath.Clean(resolved)
			if _, dup := added[cleaned]; dup {
				continue
			}
			added[cleaned] = struct{}{}
			out = append(out, cleaned)
		}
	}
	return out
}

func (d *Detector) parseConfigFile(ctx context.Context, path string, visited map[string]struct{}, accessLogs *[]string) {
	if ctx.Err() != nil {
		return
	}
	clean := filepath.Clean(path)
	if _, ok := visited[clean]; ok {
		return
	}
	if len(visited) >= maxConfigFiles {
		return
	}
	visited[clean] = struct{}{}
	fi, err := os.Stat(clean)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxConfigFileBytes {
		return
	}
	data, err := os.ReadFile(clean)
	if err != nil {
		return
	}
	for _, tokens := range parseDirectives(string(data)) {
		if len(tokens) == 0 {
			continue
		}
		switch tokens[0] {
		case "include":
			if len(tokens) < 2 || strings.Contains(tokens[1], "$") {
				continue
			}
			pattern := tokens[1]
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(filepath.Dir(clean), pattern)
			}
			matches, err := filepath.Glob(pattern)
			if err != nil {
				continue
			}
			for _, match := range matches {
				d.parseConfigFile(ctx, match, visited, accessLogs)
			}
		case "access_log":
			if len(tokens) < 2 || strings.Contains(tokens[1], "$") {
				continue
			}
			target := tokens[1]
			if target == "off" || strings.HasPrefix(target, "syslog:") {
				continue
			}
			for _, resolved := range resolveAccessLogPath(target, clean) {
				*accessLogs = append(*accessLogs, resolved)
			}
		}
	}
}

// resolveAccessLogPath turns an access_log target into existing concrete file
// paths. Relative targets are tried against the config file directory and its
// parent (nginx prefix when the file lives in conf/).
func resolveAccessLogPath(target, configPath string) []string {
	target = strings.TrimSpace(target)
	if target == "" || target == "off" || strings.HasPrefix(target, "syslog:") || strings.Contains(target, "$") {
		return nil
	}
	if filepath.IsAbs(target) {
		if fileExists(target) {
			return []string{filepath.Clean(target)}
		}
		return nil
	}
	var candidates []string
	if configPath != "" {
		dir := filepath.Dir(configPath)
		candidates = append(candidates,
			filepath.Join(dir, target),
			filepath.Join(filepath.Dir(dir), target),
		)
	}
	candidates = append(candidates, filepath.Join("/var/log/nginx", filepath.Base(target)))
	seen := make(map[string]struct{}, len(candidates))
	var out []string
	for _, candidate := range candidates {
		clean := filepath.Clean(candidate)
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		if fileExists(clean) {
			out = append(out, clean)
		}
	}
	return out
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// parseDirectives tokenizes nginx config text into whitespace-delimited
// directives ending with ';'. Block braces reset the current statement and
// comments/quotes are honored.
func parseDirectives(data string) [][]string {
	var out [][]string
	var tokens []string
	var buf strings.Builder
	inQuote := byte(0)
	escaped := false
	inComment := false
	flushToken := func() {
		if buf.Len() > 0 {
			tokens = append(tokens, buf.String())
			buf.Reset()
		}
	}
	flushDirective := func() {
		flushToken()
		if len(tokens) > 0 {
			out = append(out, tokens)
			tokens = nil
		}
	}
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inComment {
			if c == '\n' {
				inComment = false
			}
			continue
		}
		if inQuote != 0 {
			if escaped {
				buf.WriteByte(c)
				escaped = false
				continue
			}
			if c == '\\' && inQuote == '"' {
				escaped = true
				continue
			}
			if c == inQuote {
				inQuote = 0
				continue
			}
			buf.WriteByte(c)
			continue
		}
		switch c {
		case '#':
			inComment = true
		case '"', '\'':
			inQuote = c
		case ' ', '\t', '\r', '\n':
			flushToken()
		case '{', '}':
			tokens = nil
			buf.Reset()
		case ';':
			flushDirective()
		default:
			buf.WriteByte(c)
		}
	}
	return out
}

func (d *Detector) inspect(ctx context.Context, path, format string, budget *int64) (protocol.NginxLogInfo, bool) {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return protocol.NginxLogInfo{}, false
	}
	clean := filepath.Clean(path)
	size := fi.Size()
	mtime := fi.ModTime().UnixNano()
	info := protocol.NginxLogInfo{
		Path:       clean,
		Format:     format,
		SizeBytes:  size,
		ModifiedAt: fi.ModTime().UnixMilli(),
	}
	key := clean + "\x00" + format
	d.cacheMu.Lock()
	cached, ok := d.cache[key]
	d.cacheMu.Unlock()
	if ok && cached.size == size && cached.mtime == mtime && cached.format == format {
		info.SampleMatches = cached.matches
		info.Verified = cached.matches > 0
		return info, true
	}
	matches, _, sampled := sampleNginxMatches(ctx, clean, format, d.cfg.SampleBytes, budget)
	info.SampleMatches = matches
	info.Verified = matches > 0
	if sampled {
		d.cacheMu.Lock()
		if len(d.cache) >= maxSampleCacheEntries {
			d.cache = make(map[string]sampleCacheEntry)
		}
		d.cache[key] = sampleCacheEntry{size: size, mtime: mtime, format: format, matches: matches}
		d.cacheMu.Unlock()
	}
	return info, true
}

func sampleNginxMatches(ctx context.Context, path, format string, maxBytes int64, budget *int64) (matches int, bytesRead int64, sampled bool) {
	if maxBytes <= 0 {
		maxBytes = defaultSampleBytes
	}
	if budget != nil && *budget <= 0 {
		return 0, 0, false
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, true
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		return 0, 0, true
	}
	readLimit := maxBytes
	if budget != nil && *budget < readLimit {
		readLimit = *budget
	}
	if readLimit <= 0 {
		return 0, 0, false
	}
	start := int64(0)
	if fi.Size() > readLimit {
		start = fi.Size() - readLimit
	}
	buf := make([]byte, int(fi.Size()-start))
	n, _ := f.ReadAt(buf, start)
	if budget != nil {
		*budget -= int64(n)
	}
	if n == 0 {
		return 0, 0, true
	}
	data := buf[:n]
	if start > 0 {
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			return 0, int64(n), true
		}
		data = data[idx+1:]
	}
	dec, err := source.NewLineDecoder(format)
	if err != nil {
		dec, err = source.NewLineDecoder(source.FormatRaw)
		if err != nil {
			return 0, int64(n), true
		}
	}
	for _, raw := range bytes.Split(data, []byte{'\n'}) {
		if ctx != nil && ctx.Err() != nil {
			return matches, int64(n), true
		}
		line := strings.TrimSuffix(string(raw), "\r")
		if line == "" {
			continue
		}
		for _, out := range dec.Decode(line) {
			if out == "" {
				continue
			}
			if _, ok := parser.Parse(protocol.ParserNginx, out); ok {
				matches++
				if matches >= maxSampleMatches {
					return matches, int64(n), true
				}
			}
		}
	}
	return matches, int64(n), true
}

func normalizeFormat(format string) string {
	normalized, err := source.NormalizeFormat(format)
	if err != nil {
		return source.FormatAuto
	}
	return normalized
}

func looksLikeErrorLog(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "error")
}

func originPriority(origin string) int {
	switch origin {
	case protocol.NginxLogOriginConfigured:
		return 4
	case protocol.NginxLogOriginConfigFile:
		return 3
	case protocol.NginxLogOriginCommon:
		return 2
	case protocol.NginxLogOriginContainer:
		return 1
	default:
		return 0
	}
}
