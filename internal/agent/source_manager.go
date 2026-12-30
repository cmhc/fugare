package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/fugare/fugare/internal/agent/state"
	"github.com/fugare/fugare/internal/discovery"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/source"
)

// LogSourcesMetaKey is the local meta key holding the JSON of the last
// successfully applied center-managed LogSourcesConfig.
const LogSourcesMetaKey = "log_sources.desired.v1"

// LocalLogSource pairs the single protocol descriptor of one local log source
// with the runtime source built from it. The descriptor drives reporting,
// dryrun and nginx detection. Source may be nil for a descriptor-only local
// entry that participates in dryrun/nginx detection without tailing.
type LocalLogSource struct {
	Descriptor protocol.LogSource
	Source     source.LogSource
}

// ManagedSourceBuilder constructs the runtime log source for one validated
// center-managed descriptor. The default builder is BuildManagedLogSource.
// Tests may inject a fake builder through SourceManagerOptions.
type ManagedSourceBuilder func(src protocol.LogSource, onError func(error)) (source.LogSource, error)

// SourceManagerOptions configures a SourceManager. State is required; all
// other fields are optional.
type SourceManagerOptions struct {
	// State is the durable local store used to read and persist the last
	// successfully applied managed log sources config.
	State *state.Store
	// Logger receives diagnostics. Nil uses log.Default().
	Logger *log.Logger
	// Emit receives every line emitted by an active source. Nil discards
	// lines.
	Emit func(line string)
	// OnError receives contextual source runtime errors. Nil logs through
	// Logger.
	OnError func(error)
	// OnStatusChange is called after a runtime source error or recovery
	// changes the effective reported status. It is invoked without internal
	// locks held.
	OnStatusChange func()

	// LocalSources are the agent.json sources started when no valid persisted
	// managed config exists. Each descriptor is the single source for
	// reporting, dryrun and nginx detection.
	LocalSources []LocalLogSource

	// BuildManagedSource overrides the managed source builder. Nil uses
	// BuildManagedLogSource.
	BuildManagedSource ManagedSourceBuilder
}

// SourceManagerSnapshot is a consistent view of the manager state and the
// sources currently in effect.
type SourceManagerSnapshot struct {
	Managed         bool
	Revision        int64
	Status          string
	ErrorCode       string
	Error           string
	Sources         []protocol.LogSource
	DryrunSources   []DryrunSource
	NginxConfigured []discovery.ConfiguredSource
}

// SourceManager runs local or center-managed log sources. Each active source
// has its own context and completion signal. Apply diffs the desired managed
// config against the active managed sources by fingerprint so unchanged
// sources keep running (and keep their in-memory read position). Failed
// applies leave the active sources and persisted meta untouched.
type SourceManager struct {
	store          *state.Store
	logger         *log.Logger
	emit           func(line string)
	onErr          func(error)
	onStatusChange func()
	build          ManagedSourceBuilder

	baseCtx   context.Context
	cancel    context.CancelFunc
	closeCh   chan struct{}
	closeOnce sync.Once

	// opMu serializes Apply, RecordFailure and Close. active is guarded by
	// opMu.
	opMu   sync.Mutex
	active []*activeLogSource
	closed bool

	// mu guards the snapshot state below.
	mu            sync.RWMutex
	managed       bool
	revision      int64
	status        string
	errorCode     string
	errorMsg      string
	descriptors   []protocol.LogSource
	runtimeErrors map[*sourceHealth]string
}

// sourceHealth tracks the runtime failure state for one active source.
type sourceHealth struct {
	active  atomic.Bool
	failing atomic.Bool
}

type activeLogSource struct {
	descriptor  protocol.LogSource
	fingerprint string
	source      source.LogSource
	ctx         context.Context
	cancel      context.CancelFunc
	done        chan struct{}
	health      *sourceHealth
}

type managedCandidate struct {
	descriptor  protocol.LogSource
	fingerprint string
	source      source.LogSource
	health      *sourceHealth
}

// NewSourceManager creates a SourceManager and starts either the last valid
// persisted managed config or the local sources. The parent context cancels
// and stops every active source when done.
func NewSourceManager(ctx context.Context, opts SourceManagerOptions) (*SourceManager, error) {
	if ctx == nil {
		return nil, errors.New("agent: source manager context is nil")
	}
	if opts.State == nil {
		return nil, errors.New("agent: source manager state store is required")
	}
	logger := opts.Logger
	if logger == nil {
		logger = log.Default()
	}
	onError := opts.OnError
	if onError == nil {
		onError = func(err error) {
			logger.Printf("agent log source: %v", err)
		}
	}
	build := opts.BuildManagedSource
	if build == nil {
		build = BuildManagedLogSource
	}
	baseCtx, cancel := context.WithCancel(ctx)
	m := &SourceManager{
		store:          opts.State,
		logger:         logger,
		emit:           opts.Emit,
		onErr:          onError,
		onStatusChange: opts.OnStatusChange,
		build:          build,
		baseCtx:        baseCtx,
		cancel:         cancel,
		closeCh:        make(chan struct{}),
		status:         protocol.LogSourcesStatusApplied,
		runtimeErrors:  make(map[*sourceHealth]string),
	}

	if !m.startPersistedManaged(ctx) {
		m.startLocal(opts.LocalSources)
	}

	go func() {
		select {
		case <-ctx.Done():
			_ = m.Close()
		case <-m.closeCh:
		}
	}()
	return m, nil
}

// startPersistedManaged attempts to start the last persisted managed config.
// It returns true when the manager is now running managed sources.
func (m *SourceManager) startPersistedManaged(ctx context.Context) bool {
	raw, ok, err := m.store.GetMeta(ctx, LogSourcesMetaKey)
	if err != nil {
		m.logf("read persisted log sources: %v", err)
		return false
	}
	if !ok {
		return false
	}
	var cfg protocol.LogSourcesConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		m.logf("discard corrupt persisted log sources: %v", err)
		return false
	}
	if err := cfg.Validate(); err != nil {
		m.logf("discard invalid persisted log sources: %v", err)
		return false
	}
	candidates, err := m.buildManagedCandidates(cfg.Sources)
	if err != nil {
		m.logf("build persisted log sources: %v", err)
		return false
	}
	entries := make([]*activeLogSource, 0, len(candidates))
	for _, c := range candidates {
		entries = append(entries, m.newSourceEntry(c.descriptor, c.fingerprint, c.source, c.health))
	}
	m.active = entries
	m.mu.Lock()
	m.managed = true
	m.revision = cfg.Revision
	m.status = protocol.LogSourcesStatusApplied
	m.errorCode = ""
	m.errorMsg = ""
	m.descriptors = cloneLogSources(cfg.Sources)
	m.mu.Unlock()
	m.startEntries(entries)
	return true
}

func (m *SourceManager) startLocal(local []LocalLogSource) {
	entries := make([]*activeLogSource, 0, len(local))
	descriptors := make([]protocol.LogSource, 0, len(local))
	for _, item := range local {
		desc := cloneLogSource(item.Descriptor)
		descriptors = append(descriptors, desc)
		if item.Source == nil {
			continue
		}
		health := &sourceHealth{}
		m.instrumentLocalSource(item.Source, m.sourceErrorCallback(health))
		entries = append(entries, m.newSourceEntry(desc, "", item.Source, health))
	}
	m.active = entries
	m.mu.Lock()
	m.managed = false
	m.revision = 0
	m.status = protocol.LogSourcesStatusApplied
	m.errorCode = ""
	m.errorMsg = ""
	m.descriptors = descriptors
	m.mu.Unlock()
	m.startEntries(entries)
}

func (m *SourceManager) newSourceEntry(desc protocol.LogSource, fp string, src source.LogSource, health *sourceHealth) *activeLogSource {
	ctx, cancel := context.WithCancel(m.baseCtx)
	return &activeLogSource{
		descriptor:  cloneLogSource(desc),
		fingerprint: fp,
		source:      src,
		ctx:         ctx,
		cancel:      cancel,
		done:        make(chan struct{}),
		health:      health,
	}
}

// startEntries marks the entries healthy-active before launching them so an
// immediate open/read error can be attributed to the active source.
func (m *SourceManager) startEntries(entries []*activeLogSource) {
	if len(entries) == 0 {
		return
	}
	m.mu.Lock()
	for _, entry := range entries {
		if entry.health != nil {
			entry.health.active.Store(true)
		}
	}
	m.mu.Unlock()
	for _, entry := range entries {
		m.launchEntry(entry)
	}
}

func (m *SourceManager) launchEntry(entry *activeLogSource) {
	go func() {
		defer close(entry.done)
		err := entry.source.Start(entry.ctx, m.lineCallbackForSource(entry))
		if err != nil && entry.ctx.Err() == nil {
			m.reportSourceError(entry.health, entry.descriptor, err)
		}
	}()
}

func (m *SourceManager) lineCallbackForSource(entry *activeLogSource) func(string) {
	return func(line string) {
		m.clearSourceRuntimeError(entry.health)
		m.emitLine(line)
	}
}

func (m *SourceManager) emitLine(line string) {
	if m.emit != nil {
		m.emit(line)
	}
}

func (m *SourceManager) stopSource(entry *activeLogSource) {
	if entry == nil {
		return
	}
	m.deactivateSource(entry)
	entry.cancel()
	<-entry.done
}

func (m *SourceManager) deactivateSource(entry *activeLogSource) {
	if entry == nil || entry.health == nil {
		return
	}
	m.mu.Lock()
	delete(m.runtimeErrors, entry.health)
	entry.health.active.Store(false)
	entry.health.failing.Store(false)
	m.mu.Unlock()
}

func (m *SourceManager) sourceErrorCallback(health *sourceHealth) func(error) {
	return func(err error) {
		if err == nil {
			return
		}
		m.onErr(err)
		m.recordSourceRuntimeError(health, err)
	}
}

func (m *SourceManager) reportSourceError(health *sourceHealth, desc protocol.LogSource, err error) {
	wrapped := fmt.Errorf("log source %s: %w", descriptorLabel(desc), err)
	m.onErr(wrapped)
	m.recordSourceRuntimeError(health, wrapped)
}

func (m *SourceManager) instrumentLocalSource(src source.LogSource, cb func(error)) {
	chain := func(prev func(error)) func(error) {
		return func(err error) {
			if prev != nil {
				prev(err)
			}
			cb(err)
		}
	}
	switch s := src.(type) {
	case *source.FileTail:
		s.OnError = chain(s.OnError)
	case *source.GlobTail:
		s.OnError = chain(s.OnError)
	case *source.JournaldSource:
		s.OnError = chain(s.OnError)
	}
}

func (m *SourceManager) recordSourceRuntimeError(health *sourceHealth, err error) {
	if health == nil || err == nil {
		return
	}
	msg := sanitizeLogSourceError(err)
	m.mu.Lock()
	if !health.active.Load() {
		m.mu.Unlock()
		return
	}
	oldStatus, oldCode, oldErr := m.effectiveStatusLocked()
	m.runtimeErrors[health] = msg
	health.failing.Store(true)
	newStatus, newCode, newErr := m.effectiveStatusLocked()
	m.mu.Unlock()
	if oldStatus != newStatus || oldCode != newCode || oldErr != newErr {
		m.notifyStatusChange()
	}
}

func (m *SourceManager) clearSourceRuntimeError(health *sourceHealth) {
	if health == nil || !health.failing.Load() {
		return
	}
	m.mu.Lock()
	if !health.active.Load() {
		m.mu.Unlock()
		return
	}
	oldStatus, oldCode, oldErr := m.effectiveStatusLocked()
	delete(m.runtimeErrors, health)
	health.failing.Store(false)
	newStatus, newCode, newErr := m.effectiveStatusLocked()
	m.mu.Unlock()
	if oldStatus != newStatus || oldCode != newCode || oldErr != newErr {
		m.notifyStatusChange()
	}
}

func (m *SourceManager) notifyStatusChange() {
	if m.onStatusChange != nil {
		m.onStatusChange()
	}
}

func (m *SourceManager) effectiveStatusLocked() (string, string, string) {
	if m.status == protocol.LogSourcesStatusFailed {
		return m.status, m.errorCode, m.errorMsg
	}
	if len(m.runtimeErrors) > 0 && (m.managed || m.revision > 0) {
		// LogSourcesStatus failed requires a positive attempted revision, so
		// runtime errors on unmanaged local sources (revision 0) stay logged
		// while managed runtime failures are reported to the panel.
		messages := make([]string, 0, len(m.runtimeErrors))
		for _, msg := range m.runtimeErrors {
			messages = append(messages, msg)
		}
		sort.Strings(messages)
		return protocol.LogSourcesStatusFailed, protocol.ErrCodeInternal,
			sanitizeLogSourceError(errors.New(strings.Join(messages, "; ")))
	}
	return protocol.LogSourcesStatusApplied, "", ""
}

// Apply validates, builds and persists cfg, then switches the active managed
// sources by fingerprint difference. On any failure the old sources keep
// running, meta is not overwritten and the failure is recorded in status.
func (m *SourceManager) Apply(cfg protocol.LogSourcesConfig) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if m.closed {
		return errors.New("agent: source manager is closed")
	}
	if err := cfg.Validate(); err != nil {
		if cfg.Revision > 0 {
			m.setFailureLocked(cfg.Revision, protocol.ErrCodeValidationError, err)
		}
		return fmt.Errorf("agent: apply log sources: %w", err)
	}
	candidates, err := m.buildManagedCandidates(cfg.Sources)
	if err != nil {
		m.setFailureLocked(cfg.Revision, protocol.ErrCodeInternal, err)
		return fmt.Errorf("agent: apply log sources: %w", err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		wrapped := fmt.Errorf("marshal log sources config: %w", err)
		m.setFailureLocked(cfg.Revision, protocol.ErrCodeInternal, wrapped)
		return fmt.Errorf("agent: apply log sources: %w", wrapped)
	}
	if err := m.store.SetMeta(m.baseCtx, LogSourcesMetaKey, string(data)); err != nil {
		wrapped := fmt.Errorf("persist log sources config: %w", err)
		m.setFailureLocked(cfg.Revision, protocol.ErrCodeInternal, wrapped)
		return fmt.Errorf("agent: apply log sources: %w", wrapped)
	}

	m.mu.RLock()
	wasManaged := m.managed
	m.mu.RUnlock()

	var toStart []*activeLogSource
	if !wasManaged {
		for _, entry := range m.active {
			m.stopSource(entry)
		}
		entries := make([]*activeLogSource, 0, len(candidates))
		for _, c := range candidates {
			entries = append(entries, m.newSourceEntry(c.descriptor, c.fingerprint, c.source, c.health))
		}
		m.active = entries
		toStart = entries
	} else {
		existing := make(map[string]*activeLogSource, len(m.active))
		for _, entry := range m.active {
			existing[entry.fingerprint] = entry
		}
		desired := make(map[string]struct{}, len(candidates))
		for _, c := range candidates {
			desired[c.fingerprint] = struct{}{}
		}
		// Stop removed or changed sources and wait for them to exit before
		// starting any replacement.
		for fp, entry := range existing {
			if _, keep := desired[fp]; !keep {
				m.stopSource(entry)
			}
		}
		next := make([]*activeLogSource, 0, len(candidates))
		for _, c := range candidates {
			if entry, ok := existing[c.fingerprint]; ok {
				next = append(next, entry)
				continue
			}
			entry := m.newSourceEntry(c.descriptor, c.fingerprint, c.source, c.health)
			next = append(next, entry)
			toStart = append(toStart, entry)
		}
		m.active = next
	}

	m.mu.Lock()
	m.managed = true
	m.revision = cfg.Revision
	m.status = protocol.LogSourcesStatusApplied
	m.errorCode = ""
	m.errorMsg = ""
	m.descriptors = cloneLogSources(cfg.Sources)
	m.mu.Unlock()
	m.startEntries(toStart)
	return nil
}

func (m *SourceManager) buildManagedCandidates(sources []protocol.LogSource) ([]managedCandidate, error) {
	candidates := make([]managedCandidate, 0, len(sources))
	for i, desc := range sources {
		health := &sourceHealth{}
		src, err := m.build(cloneLogSource(desc), m.sourceErrorCallback(health))
		if err != nil {
			return nil, fmt.Errorf("build log source %d (%s): %w", i, descriptorLabel(desc), err)
		}
		if src == nil {
			return nil, fmt.Errorf("build log source %d (%s): nil source", i, descriptorLabel(desc))
		}
		candidates = append(candidates, managedCandidate{
			descriptor:  cloneLogSource(desc),
			fingerprint: sourceFingerprint(desc),
			source:      src,
			health:      health,
		})
	}
	return candidates, nil
}

// RecordFailure records a failed apply attempt without stopping active
// sources or modifying persisted meta. Revisions <= 0 are ignored.
func (m *SourceManager) RecordFailure(revision int64, code string, err error) {
	if revision <= 0 {
		return
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if m.closed {
		return
	}
	m.setFailureLocked(revision, code, err)
}

// setFailureLocked updates only status fields. Callers must hold opMu.
func (m *SourceManager) setFailureLocked(revision int64, code string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revision = revision
	m.status = protocol.LogSourcesStatusFailed
	m.errorCode = normalizeLogSourceErrorCode(code)
	m.errorMsg = sanitizeLogSourceError(err)
}

// Snapshot returns a consistent copy of the manager state, normalized source
// list, current dryrun sources and nginx configured file sources.
func (m *SourceManager) Snapshot() SourceManagerSnapshot {
	m.mu.RLock()
	managed := m.managed
	revision := m.revision
	status, errorCode, errorMsg := m.effectiveStatusLocked()
	descriptors := cloneLogSources(m.descriptors)
	m.mu.RUnlock()

	snap := SourceManagerSnapshot{
		Managed:   managed,
		Revision:  revision,
		Status:    status,
		ErrorCode: errorCode,
		Error:     errorMsg,
		Sources:   m.normalizeLogSources(descriptors),
	}
	snap.DryrunSources, snap.NginxConfigured = dryrunAndNginxFromDescriptors(descriptors)
	return snap
}

// Status returns the normalized protocol status reported in report_state.
func (m *SourceManager) Status() protocol.LogSourcesStatus {
	snap := m.Snapshot()
	return protocol.LogSourcesStatus{
		Managed:   snap.Managed,
		Revision:  snap.Revision,
		Status:    snap.Status,
		ErrorCode: snap.ErrorCode,
		Error:     snap.Error,
		Sources:   snap.Sources,
	}
}

func (m *SourceManager) DryrunSources() []DryrunSource {
	return m.Snapshot().DryrunSources
}

func (m *SourceManager) NginxConfiguredSources() []discovery.ConfiguredSource {
	return m.Snapshot().NginxConfigured
}

// Close cancels and waits for every active source. It is idempotent.
func (m *SourceManager) Close() error {
	m.closeOnce.Do(func() {
		m.cancel()
		close(m.closeCh)
	})
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	for _, entry := range m.active {
		m.stopSource(entry)
	}
	m.active = nil
	return nil
}

func (m *SourceManager) normalizeLogSources(descriptors []protocol.LogSource) []protocol.LogSource {
	out := make([]protocol.LogSource, 0, len(descriptors))
	seen := make(map[string]struct{}, len(descriptors))
	truncated := false
	for _, raw := range descriptors {
		desc := cloneLogSource(raw)
		if err := desc.Validate(); err != nil {
			m.logf("skip invalid reported log source %s: %v", descriptorLabel(desc), err)
			continue
		}
		key := descriptorIdentity(desc)
		if _, dup := seen[key]; dup {
			continue
		}
		if len(out) >= protocol.MaxLogSources {
			truncated = true
			continue
		}
		seen[key] = struct{}{}
		out = append(out, desc)
	}
	if truncated {
		m.logf("reported log sources truncated to %d entries", protocol.MaxLogSources)
	}
	return out
}

func (m *SourceManager) logf(format string, args ...any) {
	if m.logger != nil {
		m.logger.Printf(format, args...)
	}
}

func sourceFingerprint(desc protocol.LogSource) string {
	typ := desc.Type
	name := desc.Path
	format := ""
	if typ == protocol.LogSourceTypeJournald {
		name = desc.Unit
	} else {
		if canonical, err := source.NormalizeFormat(desc.Format); err == nil {
			format = canonical
		} else {
			format = desc.Format
		}
	}
	excludes := append([]string(nil), desc.Exclude...)
	sort.Strings(excludes)
	return typ + "\x00" + name + "\x00" + format + "\x00" + strings.Join(excludes, "\x01")
}

func descriptorIdentity(desc protocol.LogSource) string {
	if desc.Type == protocol.LogSourceTypeJournald {
		return desc.Type + "\x00" + desc.Unit
	}
	return desc.Type + "\x00" + desc.Path
}

func descriptorLabel(desc protocol.LogSource) string {
	if desc.Type == protocol.LogSourceTypeJournald {
		return "journald:" + desc.Unit
	}
	return desc.Type + ":" + desc.Path
}

func normalizeLogSourceErrorCode(code string) string {
	if protocol.IsValidErrorCode(code) {
		return code
	}
	return protocol.ErrCodeInternal
}

func sanitizeLogSourceError(err error) string {
	if err == nil {
		return "unknown error"
	}
	text := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, err.Error())
	text = strings.Join(strings.Fields(text), " ")
	if text == "" {
		return "unknown error"
	}
	if len(text) > protocol.MaxLogSourceErrorBytes {
		b := []byte(text)[:protocol.MaxLogSourceErrorBytes]
		for len(b) > 0 && !utf8.Valid(b) {
			b = b[:len(b)-1]
		}
		text = strings.TrimSpace(string(b))
		if text == "" {
			return "unknown error"
		}
	}
	return text
}

func cloneLogSource(src protocol.LogSource) protocol.LogSource {
	src.Exclude = append([]string(nil), src.Exclude...)
	return src
}

func cloneLogSources(sources []protocol.LogSource) []protocol.LogSource {
	if len(sources) == 0 {
		return nil
	}
	out := make([]protocol.LogSource, 0, len(sources))
	for _, src := range sources {
		out = append(out, cloneLogSource(src))
	}
	return out
}

func dryrunAndNginxFromDescriptors(descriptors []protocol.LogSource) ([]DryrunSource, []discovery.ConfiguredSource) {
	dryrun := make([]DryrunSource, 0, len(descriptors))
	nginx := make([]discovery.ConfiguredSource, 0, len(descriptors))
	for _, desc := range descriptors {
		if desc.Type != protocol.LogSourceTypeFile {
			continue
		}
		exclude := append([]string(nil), desc.Exclude...)
		dryrun = append(dryrun, DryrunSource{
			Path:    desc.Path,
			Format:  desc.Format,
			Exclude: exclude,
		})
		nginx = append(nginx, discovery.ConfiguredSource{
			Path:    desc.Path,
			Format:  desc.Format,
			Exclude: append([]string(nil), desc.Exclude...),
		})
	}
	return dryrun, nginx
}
