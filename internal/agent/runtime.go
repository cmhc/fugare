// Package agent implements the fugare-agent runtime: log source ingestion,
// deterministic rule evaluation, local enforcement with whitelist protection,
// durable offline event queueing, expiry sweeping, dryrun replay and the
// outbound WebSocket client that keeps the agent in sync with fugare-center.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fugare/fugare/internal/agent/state"
	"github.com/fugare/fugare/internal/discovery"
	"github.com/fugare/fugare/internal/enforcer"
	"github.com/fugare/fugare/internal/engine"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/selfupdate"
	"github.com/fugare/fugare/internal/version"
)

// Default runtime intervals and limits.
const (
	DefaultSweepInterval          = time.Second
	DefaultReportInterval         = protocol.HeartbeatIntervalSeconds * time.Second
	DefaultReconnectMin           = time.Second
	DefaultReconnectMax           = 60 * time.Second
	DefaultEventRetryMin          = time.Second
	DefaultEventRetryMax          = 60 * time.Second
	DefaultAckTimeout             = 10 * time.Second
	DefaultDryrunMaxBytes         = 1 << 20
	DefaultWriteTimeout           = 10 * time.Second
	DefaultWebSocketHandshake     = 10 * time.Second
	DefaultNginxLogInterval       = 5 * time.Minute
	DefaultAgentUpdateTimeout     = 2 * time.Minute
	DefaultAgentUpdateRestartWait = 500 * time.Millisecond
	DefaultShutdownDrainTimeout   = 2 * time.Second
	nginxLogDetectTimeout         = 15 * time.Second
	// DefaultIngestQueueSize bounds the per-runtime queue between log source
	// readers and the single line-processing worker.
	DefaultIngestQueueSize = 1024
)

// NginxLogDetector discovers local nginx log paths for report_state.
// *discovery.Detector implements it.
type NginxLogDetector interface {
	Detect(ctx context.Context, configured []discovery.ConfiguredSource) []protocol.NginxLogInfo
}

// Config configures a Runtime. Zero values select production defaults:
// SystemClock, protocol.NewID, SystemNetInfo, 1s sweep and reconnect intervals,
// 15s report interval, 1s→60s event retry backoff and a 1 MiB dryrun tail.
type Config struct {
	// ServerID is the server identity assigned by the center at enrollment.
	ServerID string
	// CenterURL is the center base URL (http/https) or a WebSocket URL.
	CenterURL string
	// Token is the per-agent bearer token from enrollment.
	Token string

	Hostname string
	Version  string
	OS       string
	Arch     string

	// State is the durable local store. Required.
	State *state.Store
	// Enforcer applies bans. Required.
	Enforcer enforcer.Enforcer
	// NetInfo supplies local interface IPs, default gateways and DNS servers
	// merged into the whitelist. Nil uses engine.NewSystemNetInfo().
	NetInfo engine.NetInfo
	// Clock supplies every runtime timestamp. Nil uses engine.SystemClock.
	Clock engine.Clock
	// NewID generates IDs for events and envelopes. Nil uses protocol.NewID.
	NewID func() string

	// LocalWhitelist is the agent-local whitelist merged with loopback,
	// NetInfo and the center global whitelist.
	LocalWhitelist []string
	// LocalSources are the local agent.json sources and their descriptors.
	// The descriptor is the single source for report_state, dryrun and nginx
	// detection; Source is started when no persisted managed config exists.
	// A local-only descriptor uses base validation, so any local path pattern
	// and from_beginning semantics are accepted.
	LocalSources []LocalLogSource
	// BuildManagedSource overrides the source builder used when applying
	// center-managed log source configs. Nil uses BuildManagedLogSource.
	BuildManagedSource ManagedSourceBuilder
	// NginxLogDetector discovers nginx access log paths for report_state. Nil
	// disables detection (the reported list stays empty).
	NginxLogDetector NginxLogDetector
	// NginxLogDetectInterval controls periodic rediscovery. Defaults to
	// DefaultNginxLogInterval when NginxLogDetector is set.
	NginxLogDetectInterval time.Duration
	// SelfUpdate installs a new agent binary when the center requests an
	// update. Nil uses selfupdate.Run against CenterURL.
	SelfUpdate func(ctx context.Context, centerURL string) (selfupdate.Result, error)
	// RestartAgent restarts the agent service after a successful update. Nil
	// uses selfupdate.RestartService.
	RestartAgent func() error
	// AgentUpdateRestartDelay delays the service restart after reporting the
	// update result. Defaults to DefaultAgentUpdateRestartWait.
	AgentUpdateRestartDelay time.Duration
	DryrunMaxBytes          int64
	// ShutdownDrainTimeout bounds how long processIngestQueue drains queued
	// lines after its context is cancelled. Zero uses
	// DefaultShutdownDrainTimeout.
	ShutdownDrainTimeout time.Duration

	HeartbeatInterval time.Duration
	ReportInterval    time.Duration
	SweepInterval     time.Duration
	ReconnectMin      time.Duration
	ReconnectMax      time.Duration
	EventRetryMin     time.Duration
	EventRetryMax     time.Duration
	AckTimeout        time.Duration
	WriteTimeout      time.Duration
	// Logger receives runtime diagnostics. Nil uses log.Default().
	Logger *log.Logger
}

func normalizeConfig(cfg Config) (Config, error) {
	if strings.TrimSpace(cfg.ServerID) == "" {
		return Config{}, errors.New("agent: ServerID is required")
	}
	if cfg.State == nil {
		return Config{}, errors.New("agent: State store is required")
	}
	if cfg.Enforcer == nil {
		return Config{}, errors.New("agent: Enforcer is required")
	}
	if cfg.Hostname == "" {
		if host, err := os.Hostname(); err == nil {
			cfg.Hostname = host
		}
		if cfg.Hostname == "" {
			cfg.Hostname = "fugare-agent"
		}
	}
	if cfg.Version == "" {
		cfg.Version = version.String()
	}
	if cfg.OS == "" {
		cfg.OS = runtime.GOOS
	}
	if cfg.Arch == "" {
		cfg.Arch = runtime.GOARCH
	}
	if cfg.Clock == nil {
		cfg.Clock = engine.SystemClock{}
	}
	if cfg.NewID == nil {
		cfg.NewID = protocol.NewID
	}
	if cfg.NetInfo == nil {
		cfg.NetInfo = engine.NewSystemNetInfo()
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	cfg.SweepInterval = durationOr(cfg.SweepInterval, DefaultSweepInterval)
	cfg.HeartbeatInterval = durationOr(cfg.HeartbeatInterval, DefaultReportInterval)
	cfg.ReportInterval = durationOr(cfg.ReportInterval, cfg.HeartbeatInterval)
	cfg.ReconnectMin = durationOr(cfg.ReconnectMin, DefaultReconnectMin)
	cfg.ReconnectMax = durationOr(cfg.ReconnectMax, DefaultReconnectMax)
	if cfg.ReconnectMax < cfg.ReconnectMin {
		cfg.ReconnectMax = cfg.ReconnectMin
	}
	cfg.EventRetryMin = durationOr(cfg.EventRetryMin, DefaultEventRetryMin)
	cfg.EventRetryMax = durationOr(cfg.EventRetryMax, DefaultEventRetryMax)
	if cfg.EventRetryMax < cfg.EventRetryMin {
		cfg.EventRetryMax = cfg.EventRetryMin
	}
	cfg.AckTimeout = durationOr(cfg.AckTimeout, DefaultAckTimeout)
	cfg.WriteTimeout = durationOr(cfg.WriteTimeout, DefaultWriteTimeout)
	cfg.NginxLogDetectInterval = durationOr(cfg.NginxLogDetectInterval, DefaultNginxLogInterval)
	cfg.AgentUpdateRestartDelay = durationOr(cfg.AgentUpdateRestartDelay, DefaultAgentUpdateRestartWait)
	cfg.ShutdownDrainTimeout = durationOr(cfg.ShutdownDrainTimeout, DefaultShutdownDrainTimeout)
	if cfg.DryrunMaxBytes <= 0 {
		cfg.DryrunMaxBytes = DefaultDryrunMaxBytes
	}
	return cfg, nil
}

func durationOr(v, def time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return def
}

// Runtime is the agent runtime. Its exported methods are safe for concurrent
// use; state-mutating operations (line processing, expiry sweeping and center
// message application) are serialized.
type Runtime struct {
	cfg       Config
	clock     engine.Clock
	newID     func() string
	engine    *engine.Engine
	whitelist *engine.WhitelistSet
	store     *state.Store
	enforcer  enforcer.Enforcer
	ws        *wsClient

	mu           sync.Mutex
	queueNotify  chan struct{}
	reportNotify chan struct{}
	ingestQ      chan string
	// nginxLogs is the latest local nginx log discovery result reported in
	// report_state. detectMu serializes detector runs.
	nginxLogsMu   sync.RWMutex
	nginxLogs     []protocol.NginxLogInfo
	detectMu      sync.Mutex
	agentUpdateMu sync.Mutex
	agentUpdating bool
	droppedCount  atomic.Int64
	// ingestDropped counts log lines left in ingestQ when shutdown drain
	// times out.
	ingestDropped atomic.Int64
	// sourceMgrMu guards sourceMgr, which is created by Run and owns the
	// currently effective local or center-managed log sources.
	sourceMgrMu sync.RWMutex
	sourceMgr   *SourceManager
	// syncBoundary holds local scope=local/source=agent_rule decision IDs
	// present after the offline queue was drained for the current connection
	// (recorded before sync_done). Snapshot reconciliation may remove only
	// these already-reported decisions when their ID disappears from
	// active_center_decision_ids; decisions created after the boundary are
	// left to the next sync. A nil map means no connection boundary has been
	// recorded yet (for example in direct unit calls).
	syncBoundary map[string]struct{}
}

// New creates a Runtime and performs startup initialization: Validate Enforcer
// (Ensure), load any persisted policy snapshot, global whitelist and paused
// rules, build the merged whitelist and re-apply still-active local decisions
// to the Enforcer.
func New(ctx context.Context, cfg Config) (*Runtime, error) {
	if ctx == nil {
		return nil, errors.New("agent: context is nil")
	}
	cfg, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}
	r := &Runtime{
		cfg:          cfg,
		clock:        cfg.Clock,
		newID:        cfg.NewID,
		store:        cfg.State,
		enforcer:     cfg.Enforcer,
		queueNotify:  make(chan struct{}, 1),
		reportNotify: make(chan struct{}, 1),
		ingestQ:      make(chan string, DefaultIngestQueueSize),
		mu:           sync.Mutex{},
	}
	wl := r.buildWhitelist(nil)
	r.whitelist = wl
	r.engine = engine.New(engine.Options{
		ServerID:  cfg.ServerID,
		Clock:     cfg.Clock,
		NewID:     cfg.NewID,
		Whitelist: wl,
	})
	r.ws = newWSClient(r)

	if err := r.enforcer.Ensure(ctx); err != nil {
		return nil, fmt.Errorf("agent: ensure enforcer: %w", err)
	}

	var rules []protocol.Rule
	snapshot, err := r.store.LoadPolicySnapshot(ctx)
	switch {
	case err == nil:
		wl = r.buildWhitelist(snapshot.GlobalWhitelist)
		r.whitelist = wl
		r.engine.SetWhitelist(wl)
		r.engine.SetRules(snapshot.Rules)
		rules = snapshot.Rules
	case errors.Is(err, state.ErrPolicyNotFound):
		rules = nil
	default:
		return nil, fmt.Errorf("agent: load policy snapshot: %w", err)
	}

	// Discard persisted pauses that no longer match the loaded rules, then
	// restore the remaining pauses into the engine's circuit breaker.
	if _, err := r.store.ReconcilePausedRules(ctx, rules); err != nil {
		return nil, fmt.Errorf("agent: reconcile paused rules: %w", err)
	}
	paused, err := r.store.PausedRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("agent: load paused rules: %w", err)
	}
	restored := make([]engine.PausedRule, 0, len(paused))
	for _, p := range paused {
		restored = append(restored, engine.PausedRule{
			RuleID:   p.RuleID,
			Version:  p.RuleVersion,
			PausedAt: p.PausedAt,
		})
	}
	r.engine.CircuitBreaker().Restore(restored)

	// Re-apply active local decisions so a fresh Enforcer (for example the
	// memory backend in tests or a recreated nftables table) matches state.
	if err := r.reapplyActiveDecisions(ctx); err != nil {
		return nil, err
	}
	if r.cfg.NginxLogDetector != nil {
		detectCtx, cancel := context.WithTimeout(ctx, nginxLogDetectTimeout)
		r.refreshNginxLogs(detectCtx)
		cancel()
	}
	return r, nil
}

func (r *Runtime) sourceManager() *SourceManager {
	r.sourceMgrMu.RLock()
	defer r.sourceMgrMu.RUnlock()
	return r.sourceMgr
}

func (r *Runtime) setSourceManager(m *SourceManager) {
	r.sourceMgrMu.Lock()
	r.sourceMgr = m
	r.sourceMgrMu.Unlock()
}

// triggerReport asks the active WebSocket session to send report_state
// immediately instead of waiting for the next heartbeat.
func (r *Runtime) triggerReport() {
	if r.reportNotify == nil {
		return
	}
	select {
	case r.reportNotify <- struct{}{}:
	default:
	}
}

// NowMS returns the runtime's injected clock in Unix milliseconds.
func (r *Runtime) NowMS() int64 { return r.nowMS() }

func (r *Runtime) nowMS() int64 {
	return r.clock.Now().UnixMilli()
}

func (r *Runtime) Store() *state.Store { return r.store }

func (r *Runtime) Enforcer() enforcer.Enforcer { return r.enforcer }

func (r *Runtime) Engine() *engine.Engine { return r.engine }

func (r *Runtime) Whitelist() *engine.WhitelistSet {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.whitelist
}

// DroppedEvents returns the number of queued events discarded after a
// permanent (non-retryable) center ack error.
func (r *Runtime) DroppedEvents() int64 {
	return r.droppedCount.Load()
}

func (r *Runtime) logf(format string, args ...any) {
	if r.cfg.Logger != nil {
		r.cfg.Logger.Printf(format, args...)
	}
}

// Run starts the log sources, expiry sweeper and outbound WebSocket client and
// blocks until ctx is cancelled. Sources and the WebSocket client stop on ctx
// cancellation; Run returns nil.
func (r *Runtime) Run(ctx context.Context) error {
	if ctx == nil {
		return errors.New("agent: context is nil")
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The ingest worker stays alive while sources are closing so lines emitted
	// during shutdown are still consumed. It is cancelled only after
	// manager.Close has stopped every source, which guarantees the queue is
	// final before drainIngestQueue decides it is empty.
	ingestCtx, stopIngest := context.WithCancel(context.Background())
	defer stopIngest()
	drainIngest := make(chan struct{})

	if _, err := r.SweepExpired(runCtx); err != nil {
		r.logf("initial expiry sweep: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r.processIngestQueueWithDrain(ingestCtx, drainIngest)
	}()

	manager, err := NewSourceManager(runCtx, SourceManagerOptions{
		State:              r.store,
		Logger:             r.cfg.Logger,
		Emit:               r.sourceLineHandler(runCtx),
		OnError:            func(err error) { r.logf("log source: %v", err) },
		OnStatusChange:     r.triggerReport,
		LocalSources:       r.cfg.LocalSources,
		BuildManagedSource: r.cfg.BuildManagedSource,
	})
	if err != nil {
		stopIngest()
		wg.Wait()
		return fmt.Errorf("agent: start log source manager: %w", err)
	}
	r.setSourceManager(manager)
	if r.cfg.NginxLogDetector != nil {
		detectCtx, detectCancel := context.WithTimeout(runCtx, nginxLogDetectTimeout)
		r.refreshNginxLogs(detectCtx)
		detectCancel()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		r.sweepLoop(runCtx)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := r.ws.Run(runCtx); err != nil && runCtx.Err() == nil {
			r.logf("websocket client stopped: %v", err)
		}
	}()

	if r.cfg.NginxLogDetector != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.nginxLogLoop(runCtx)
		}()
	}

	<-runCtx.Done()
	cancel()
	if err := manager.Close(); err != nil {
		r.logf("close log source manager: %v", err)
	}
	// All sources have stopped emitting; only now trigger the bounded drain.
	// The worker drains on a detached bounded context, so it can finish an
	// in-flight line before entering drain mode. As a hard stop, cancel
	// ingestCtx after the same budget in case an in-flight line is stuck.
	close(drainIngest)
	drainTimeout := r.cfg.ShutdownDrainTimeout
	if drainTimeout <= 0 {
		drainTimeout = DefaultShutdownDrainTimeout
	}
	hardStop := time.AfterFunc(drainTimeout, stopIngest)
	wg.Wait()
	hardStop.Stop()
	stopIngest()
	return nil
}

// processIngestQueue is the single worker that consumes log lines emitted by
// sources. It decouples file/journald readers from rule evaluation, persistence
// and enforcer I/O; the bounded channel applies backpressure when processing
// falls behind instead of growing memory without limit.
func (r *Runtime) processIngestQueue(ctx context.Context) {
	r.processIngestQueueWithDrain(ctx, nil)
}

// processIngestQueueWithDrain runs the ingest worker until either ctx is
// cancelled or drain is closed. A closed drain channel requests the bounded
// shutdown drain without cancelling ctx, so a line already being processed can
// finish instead of being aborted by cancellation.
func (r *Runtime) processIngestQueueWithDrain(ctx context.Context, drain <-chan struct{}) {
	for {
		if ctx.Err() != nil {
			r.drainIngestQueue(ctx)
			return
		}
		select {
		case line := <-r.ingestQ:
			if ctx.Err() != nil {
				// The receive raced with cancellation: handle this line in
				// the drain phase with a live detached context instead of
				// losing it to a cancelled ProcessLine call.
				r.drainIngestQueueWithPending(ctx, line, true)
				return
			}
			r.processIngestedLine(ctx, line)
		case <-ctx.Done():
			r.drainIngestQueue(ctx)
			return
		case <-drain:
			r.drainIngestQueue(ctx)
			return
		}
	}
}

// drainIngestQueue processes lines already accepted so a graceful shutdown
// does not lose lines read before cancellation, but bounds the extra work with
// ShutdownDrainTimeout. The drain context is detached from cancellation so
// each line still sees a live, deadline-bounded context.
func (r *Runtime) drainIngestQueue(ctx context.Context) {
	r.drainIngestQueueWithPending(ctx, "", false)
}

func (r *Runtime) drainIngestQueueWithPending(ctx context.Context, pending string, hasPending bool) {
	timeout := r.cfg.ShutdownDrainTimeout
	if timeout <= 0 {
		timeout = DefaultShutdownDrainTimeout
	}
	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()

	processed := 0
	for {
		if drainCtx.Err() != nil {
			break
		}
		if hasPending {
			if drainCtx.Err() != nil {
				break
			}
			line := pending
			pending = ""
			hasPending = false
			r.processIngestedLine(drainCtx, line)
			processed++
			continue
		}
		select {
		case line := <-r.ingestQ:
			if drainCtx.Err() != nil {
				// The deadline fired between the check and the receive: count
				// this line together with the rest left in the queue.
				remaining := 1 + r.drainRemainingIngest()
				r.recordIngestDrainTimeout(timeout, processed, remaining)
				return
			}
			r.processIngestedLine(drainCtx, line)
			processed++
		default:
			return
		}
	}
	remaining := r.drainRemainingIngest()
	if hasPending {
		remaining++
	}
	r.recordIngestDrainTimeout(timeout, processed, remaining)
}

// drainRemainingIngest non-blockingly counts lines still queued at drain
// timeout so the dropped count is exact.
func (r *Runtime) drainRemainingIngest() int {
	remaining := 0
	for {
		select {
		case <-r.ingestQ:
			remaining++
		default:
			return remaining
		}
	}
}

func (r *Runtime) recordIngestDrainTimeout(timeout time.Duration, processed, remaining int) {
	if remaining > 0 {
		r.ingestDropped.Add(int64(remaining))
	}
	r.logf("ingest queue drain timed out after %s: processed=%d remaining=%d dropped=%d", timeout, processed, remaining, remaining)
}

func (r *Runtime) processIngestedLine(ctx context.Context, line string) {
	if perr := r.ProcessLine(ctx, line); perr != nil && ctx.Err() == nil {
		r.logf("process log line: %v", perr)
	}
}

func (r *Runtime) sweepLoop(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.SweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := r.SweepExpired(ctx); err != nil && ctx.Err() == nil {
				r.logf("expiry sweep: %v", err)
			}
		}
	}
}
