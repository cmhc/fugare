package application

import (
	"context"
	"errors"
	"github.com/fugare/fugare/internal/isnil"
	"strings"
	"time"

	"github.com/fugare/fugare/internal/ai"
	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/engine"
	"github.com/fugare/fugare/internal/parser"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// AIBackendOptions configures AIBackend.
type AIBackendOptions struct {
	// Dryrun relays online agent dryruns. When nil, server_id dryruns return
	// apperr.ErrAgentOffline.
	Dryrun ai.DryrunRelay
	// DryrunTimeout bounds a single online dryrun. Defaults to
	// protocol.DefaultDryrunTimeout (30s).
	DryrunTimeout time.Duration
	// Now returns the current Unix millisecond timestamp for replay samples.
	// Defaults to protocol.NowMS.
	Now func() int64
	// Logger receives non-fatal service messages. Nil uses log.Default().
	Logger Logger
}

// AIBackend is the application adapter implementing the AI read-only Backend
// port. Server, decision, event, rule, and draft data are read through
// application services and mapped to AI/protocol DTOs; only pending AI drafts
// can be created.
type AIBackend struct {
	serviceBase
	query         *QueryService
	drafts        *AIDraftService
	dryrun        ai.DryrunRelay
	dryrunTimeout time.Duration
	now           func() int64
}

// NewAIBackend constructs an AIBackend over st. A nil store leaves the adapter
// configured but every operation returns an internal error.
func NewAIBackend(st *store.Store, opts AIBackendOptions) *AIBackend {
	dryrun := opts.Dryrun
	if isnil.IsNil(dryrun) {
		dryrun = nil
	}
	timeout := opts.DryrunTimeout
	if timeout <= 0 {
		timeout = protocol.DefaultDryrunTimeout
	}
	now := opts.Now
	if now == nil {
		now = protocol.NowMS
	}
	backend := &AIBackend{
		serviceBase:   newServiceBase(st, opts.Logger),
		query:         NewQueryService(st),
		dryrun:        dryrun,
		dryrunTimeout: timeout,
		now:           now,
	}
	backend.drafts = NewAIDraftService(st, AIDraftServiceOptions{
		Dryrun: backend,
		Now:    now,
		Logger: opts.Logger,
	})
	return backend
}

func aiServerFromApplication(srv Server) ai.Server {
	return ai.Server{
		ID:           srv.ID,
		Hostname:     srv.Hostname,
		Version:      srv.Version,
		OS:           srv.OS,
		Arch:         srv.Arch,
		EnforcerMode: srv.EnforcerMode,
		Online:       srv.Online,
		LastSeenAt:   srv.LastSeenAt,
		QueueDepth:   srv.QueueDepth,
		ActiveBans:   srv.ActiveBans,
		PausedRules:  srv.PausedRules,
		CreatedAt:    srv.CreatedAt,
	}
}

// ListServers returns enrolled servers mapped to the AI read model.
func (b *AIBackend) ListServers(ctx context.Context, args ai.ListServersArgs) ([]ai.Server, error) {
	servers, err := b.query.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ai.Server, len(servers))
	for i, srv := range servers {
		out[i] = aiServerFromApplication(srv)
	}
	return out, nil
}

// ListDecisions lists decisions using the AI tool filter mapped to the
// application decision query.
func (b *AIBackend) ListDecisions(ctx context.Context, args ai.ListDecisionsArgs) ([]protocol.Decision, error) {
	return b.query.ListDecisions(ctx, DecisionFilter{
		ServerID: args.ServerID,
		Scope:    args.Scope,
		Status:   args.Status,
		Source:   args.Source,
		Action:   args.Action,
		RuleID:   args.RuleID,
		IP:       args.IP,
		SinceMS:  args.SinceMS,
		UntilMS:  args.UntilMS,
		Limit:    args.Limit,
		Offset:   args.Offset,
	})
}

// QueryEvents lists events using the AI tool filter mapped to the application
// event query.
func (b *AIBackend) QueryEvents(ctx context.Context, args ai.QueryEventsArgs) ([]protocol.Event, error) {
	return b.query.ListEvents(ctx, EventFilter{
		ServerID: args.ServerID,
		Kind:     args.Kind,
		RuleID:   args.RuleID,
		IP:       args.IP,
		SinceMS:  args.SinceMS,
		UntilMS:  args.UntilMS,
		Limit:    args.Limit,
		Offset:   args.Offset,
	})
}

// ExplainDecision returns the decision, its rule when still present, and a
// bounded set of related events for the model to reason about. A deleted rule
// is not an error; the decision stands alone.
func (b *AIBackend) ExplainDecision(ctx context.Context, decisionID string) (ai.DecisionExplanation, error) {
	id := strings.TrimSpace(decisionID)
	if id == "" {
		return ai.DecisionExplanation{}, &protocol.ValidationError{Message: "decision_id is required"}
	}
	decision, err := b.query.GetDecision(ctx, id)
	if err != nil {
		return ai.DecisionExplanation{}, err
	}
	out := ai.DecisionExplanation{Decision: decision}
	ruleID := strings.TrimSpace(decision.RuleID)
	if ruleID != "" {
		rule, err := b.query.GetRule(ctx, ruleID)
		switch {
		case err == nil:
			out.Rule = &rule
		case errors.Is(err, ErrNotFound):
			// The rule may have been deleted; the decision stands alone.
		default:
			return ai.DecisionExplanation{}, err
		}
	}
	filter := EventFilter{
		IP:    decision.IP,
		Limit: ai.MaxUntrustedItems,
	}
	if ruleID != "" {
		filter.RuleID = ruleID
	}
	events, err := b.query.ListEvents(ctx, filter)
	if err != nil {
		return ai.DecisionExplanation{}, err
	}
	out.Events = events
	return out, nil
}

// CreateDraft stores a pending AI draft mapped from the AI-owned request. The
// stored draft is always pending with review fields and replay cleared.
func (b *AIBackend) CreateDraft(ctx context.Context, draft ai.DraftRequest) (ai.DraftPointer, error) {
	created, err := b.drafts.CreateDraft(ctx, CreateAIDraftInput{
		Rule:      draft.Rule,
		Summary:   draft.Summary,
		CreatedBy: draft.CreatedBy,
	})
	if err != nil {
		return ai.DraftPointer{}, err
	}
	return ai.DraftPointer{
		ID:      created.ID,
		Status:  created.Status,
		Rule:    created.Rule,
		Summary: created.Summary,
	}, nil
}

// DryrunRule replays a rule against either an online agent's recent logs
// (server_id, relayed through the hub) or center-supplied sample log lines.
// Replay never touches rule, decision, breaker, or enforcer state.
func (b *AIBackend) DryrunRule(ctx context.Context, req ai.DryrunRequest) (engine.ReplayResult, error) {
	if err := req.Rule.Validate(); err != nil {
		return engine.ReplayResult{}, err
	}
	serverID := strings.TrimSpace(req.ServerID)
	hasLogs := len(req.SampleLogs) > 0
	if serverID != "" && hasLogs {
		return engine.ReplayResult{}, &protocol.ValidationError{Message: "provide exactly one of server_id or sample_logs"}
	}
	if serverID == "" && !hasLogs {
		return engine.ReplayResult{}, &protocol.ValidationError{Message: "server_id or non-empty sample_logs is required"}
	}
	maxLines := req.MaxLines
	if maxLines <= 0 {
		maxLines = protocol.MaxDryrunLines
	}
	if maxLines > protocol.MaxDryrunLines {
		return engine.ReplayResult{}, &protocol.ValidationError{Message: "max_lines must not exceed the dryrun limit"}
	}

	if serverID != "" {
		// The hub relay always scans up to the protocol maximum; a narrower
		// per-call cap cannot be honored for an online agent, so reject it
		// instead of silently returning more scanned lines than requested.
		if req.MaxLines > 0 && req.MaxLines < protocol.MaxDryrunLines {
			return engine.ReplayResult{}, &protocol.ValidationError{Message: "max_lines cannot be smaller than the online dryrun limit"}
		}
		if isnil.IsNil(b.dryrun) {
			return engine.ReplayResult{}, apperr.ErrAgentOffline
		}
		draftID := strings.TrimSpace(req.DraftID)
		if draftID == "" {
			draftID = "adhoc-" + protocol.NewID()
		}
		res, err := b.dryrun.RequestDryrun(ctx, serverID, draftID, req.Rule, b.dryrunTimeout)
		if err != nil {
			return engine.ReplayResult{}, err
		}
		if res.ErrorCode != "" {
			return engine.ReplayResult{}, &apperr.Error{
				Code:    res.ErrorCode,
				Message: "agent dryrun failed with " + res.ErrorCode,
			}
		}
		sampleIPs := append([]string{}, res.SampleIPs...)
		samples := append([]protocol.Evidence{}, res.Samples...)
		for i := range samples {
			if samples[i].Fields == nil {
				samples[i].Fields = map[string]string{}
			}
		}
		return engine.ReplayResult{
			ScannedLines: res.ScannedLines,
			MatchCount:   res.MatchCount,
			SampleIPs:    sampleIPs,
			Samples:      samples,
		}, nil
	}

	if len(req.SampleLogs) > protocol.MaxDryrunLines {
		return engine.ReplayResult{}, &protocol.ValidationError{Message: "sample_logs exceeds the maximum number of lines"}
	}
	for _, line := range req.SampleLogs {
		if len(line) > parser.MaxLineBytes {
			return engine.ReplayResult{}, &protocol.ValidationError{
				Message: "sample_logs line exceeds the maximum line length",
			}
		}
	}
	lines := req.SampleLogs
	if len(lines) > maxLines {
		lines = lines[:maxLines]
	}
	res := engine.ReplayRule(req.Rule, lines, engine.ReplayOptions{
		MaxLines: maxLines,
		TS:       b.now(),
	})
	if res.SampleIPs == nil {
		res.SampleIPs = []string{}
	}
	if res.Samples == nil {
		res.Samples = []protocol.Evidence{}
	}
	return res, nil
}
