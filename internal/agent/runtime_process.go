package agent

import (
	"context"
	"errors"
	"fmt"

	"github.com/fugare/fugare/internal/engine"
	"github.com/fugare/fugare/internal/parser"
	"github.com/fugare/fugare/internal/protocol"
)

// localDescriptors returns the configured local source descriptors. It is
// used when no SourceManager is running yet (for example before Run).
func (r *Runtime) localDescriptors() []protocol.LogSource {
	out := make([]protocol.LogSource, 0, len(r.cfg.LocalSources))
	for _, item := range r.cfg.LocalSources {
		out = append(out, cloneLogSource(item.Descriptor))
	}
	return out
}

func (r *Runtime) dryrunSources() []DryrunSource {
	if m := r.sourceManager(); m != nil {
		return m.DryrunSources()
	}
	dryrun, _ := dryrunAndNginxFromDescriptors(r.localDescriptors())
	return dryrun
}

func (r *Runtime) logSourcesStatus() protocol.LogSourcesStatus {
	if m := r.sourceManager(); m != nil {
		return m.Status()
	}
	return protocol.LogSourcesStatus{
		Managed:  false,
		Revision: 0,
		Status:   protocol.LogSourcesStatusApplied,
		Sources:  []protocol.LogSource{},
	}
}

// sourceLineHandler returns the line callback shared by every active log source.
// Lines are placed on the bounded ingest queue and processed by a single
// worker started in Run, so a slow enforcer or disk never blocks a log reader
// without backpressure.
//
// While there is queue capacity the send is preferred even if ctx is already
// cancelled, so lines emitted by sources while they are closing are queued
// and drained instead of being randomly dropped by select. When the queue is
// full, ctx cancellation unblocks the source so Manager.Close cannot hang.
func (r *Runtime) sourceLineHandler(ctx context.Context) func(string) {
	return func(line string) {
		select {
		case r.ingestQ <- line:
			return
		default:
		}
		select {
		case r.ingestQ <- line:
		case <-ctx.Done():
		}
	}
}

// ApplyLogSources validates, persists and activates cfg through the running
// SourceManager. The active sources are replaced by the smallest set of
// starts/stops by source fingerprint; on failure the old sources keep running
// and the manager records the failed attempt. Nginx detection runs
// asynchronously after the apply so it never blocks the caller or the ack, and
// a report_state is triggered after the refresh (or immediately when no
// refresh is needed).
func (r *Runtime) ApplyLogSources(ctx context.Context, cfg protocol.LogSourcesConfig) error {
	err := r.applyLogSources(cfg)
	r.afterLogSourcesApply(ctx, err == nil)
	return err
}

// applyLogSources only applies cfg and returns without triggering reports or
// running nginx detection, letting the caller send its ack first.
func (r *Runtime) applyLogSources(cfg protocol.LogSourcesConfig) error {
	manager := r.sourceManager()
	if manager == nil {
		return errors.New("agent: log source manager is not running")
	}
	return manager.Apply(cfg)
}

// afterLogSourcesApply reports the applied/failed result. When nginx detection
// is enabled and the apply succeeded, the refresh runs asynchronously and the
// report_state is sent after it completes so nginx_logs reflects the newly
// effective sources.
func (r *Runtime) afterLogSourcesApply(ctx context.Context, refreshNginx bool) {
	if refreshNginx && r.cfg.NginxLogDetector != nil {
		base := context.Background()
		if manager := r.sourceManager(); manager != nil && manager.baseCtx != nil {
			base = manager.baseCtx
		} else if ctx != nil {
			base = context.WithoutCancel(ctx)
		}
		go func() {
			detectCtx, cancel := context.WithTimeout(base, nginxLogDetectTimeout)
			defer cancel()
			r.refreshNginxLogs(detectCtx)
			r.triggerReport()
		}()
		return
	}
	r.triggerReport()
}

// recordLogSourcesFailure records a rejected center config revision without
// changing active sources. The caller reports the status after acking.
func (r *Runtime) recordLogSourcesFailure(revision int64, code string, err error) {
	if manager := r.sourceManager(); manager != nil {
		manager.RecordFailure(revision, code, err)
	}
}

// ProcessLine evaluates one raw log line through the shared parsers and rule
// engine, applies any resulting bans, persists local decisions, queues events
// and reports decisions. Lines that no parser recognizes are ignored.
func (r *Runtime) ProcessLine(ctx context.Context, line string) error {
	var reports []protocol.DecisionReport
	err := func() error {
		r.mu.Lock()
		defer r.mu.Unlock()
		now := r.nowMS()
		for _, parserName := range parser.Supported() {
			fields, ok := parser.Parse(parserName, line)
			if !ok {
				continue
			}
			res := r.engine.Process(engine.Input{
				TS:     now,
				Parser: parserName,
				Fields: fields,
				Line:   line,
			})
			return r.applyResultLocked(ctx, res, now, &reports)
		}
		return nil
	}()
	if err != nil {
		return err
	}
	for _, report := range reports {
		r.sendDecision(ctx, report)
	}
	return nil
}

func (r *Runtime) applyResultLocked(ctx context.Context, res engine.Result, now int64, reportsOut *[]protocol.DecisionReport) error {
	reports := make([]protocol.DecisionReport, 0, len(res.Bans)+len(res.Rejections))

	for _, b := range res.Bans {
		if b.BanSeconds <= 0 {
			continue
		}
		d := protocol.Decision{
			ID:              b.DecisionID,
			Scope:           b.Scope,
			ServerID:        r.cfg.ServerID,
			IP:              b.IP,
			Action:          protocol.ActionBan,
			RuleID:          b.RuleID,
			Reason:          b.Reason,
			DurationSeconds: b.BanSeconds,
			ExpiresAt:       b.ExpiresAt,
			Status:          protocol.StatusActive,
			Source:          protocol.SourceAgentRule,
			CreatedBy:       "agent",
			CreatedAt:       b.TS,
		}
		if err := r.store.UpsertDecision(ctx, d); err != nil {
			return fmt.Errorf("agent: persist decision %q: %w", b.DecisionID, err)
		}
		if err := r.refreshBanLocked(ctx, b.IP, now); err != nil {
			return fmt.Errorf("agent: ban %s: %w", b.IP, err)
		}
		reports = append(reports, protocol.DecisionReport{
			DecisionID: b.DecisionID,
			IP:         b.IP,
			Action:     protocol.ActionBan,
			State:      protocol.StateApplied,
			Reason:     b.Reason,
			TS:         b.TS,
		})
	}

	for _, ev := range res.Events {
		if ev.Kind == protocol.KindCircuitBreaker && ev.Action == protocol.ActionPause && ev.RuleID != "" {
			if err := r.store.PauseRule(ctx, ev.RuleID, r.ruleVersion(ev.RuleID), ev.TS, ev.Reason); err != nil {
				return fmt.Errorf("agent: pause rule %q: %w", ev.RuleID, err)
			}
		}
	}

	if len(res.Events) > 0 {
		if err := r.enqueueEvents(ctx, now, res.Events); err != nil {
			return err
		}
	}
	for _, rej := range res.Rejections {
		reports = append(reports, rej.Report)
	}
	*reportsOut = append(*reportsOut, reports...)
	return nil
}

func (r *Runtime) ruleVersion(ruleID string) int {
	for _, rule := range r.engine.Rules() {
		if rule.ID == ruleID {
			return rule.Version
		}
	}
	return 0
}

func (r *Runtime) enqueueEvents(ctx context.Context, nowMS int64, events []protocol.Event) error {
	if len(events) == 0 {
		return nil
	}
	if nowMS <= 0 {
		nowMS = r.nowMS()
	}
	for _, ev := range events {
		if _, err := r.store.EnqueueEvent(ctx, ev, nowMS); err != nil {
			return fmt.Errorf("agent: enqueue event %q: %w", ev.ID, err)
		}
	}
	select {
	case r.queueNotify <- struct{}{}:
	default:
	}
	return nil
}

func (r *Runtime) sendDecision(ctx context.Context, report protocol.DecisionReport) {
	if err := r.ws.sendDecision(ctx, report); err != nil && !errors.Is(err, errNotConnected) && ctx.Err() == nil {
		r.logf("send decision for %q: %v", report.DecisionID, err)
	}
}
