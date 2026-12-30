package application

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/fugare/fugare/internal/isnil"
	"strings"

	"github.com/fugare/fugare/internal/ai"
	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/engine"
	"github.com/fugare/fugare/internal/parser"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

const maxAIDraftFilterIDBytes = 128

// ErrAIDraftNotFound is returned when a draft id does not exist.
var ErrAIDraftNotFound = apperr.Sentinel(protocol.ErrCodeNotFound, "ai: draft not found")

// AIDraft is the application read model for an AI-proposed rule awaiting
// review. Its JSON shape matches the existing store view.
type AIDraft struct {
	ID         string        `json:"id"`
	Status     string        `json:"status"`
	Rule       protocol.Rule `json:"rule"`
	Summary    string        `json:"summary"`
	CreatedBy  string        `json:"created_by"`
	CreatedAt  int64         `json:"created_at"`
	ReviewedBy string        `json:"reviewed_by,omitempty"`
	ReviewedAt int64         `json:"reviewed_at,omitempty"`
	RuleID     string        `json:"rule_id,omitempty"`
	Replay     *DraftReplay  `json:"replay,omitempty"`
}

// DraftReplay is the stored replay result of an AI draft.
type DraftReplay struct {
	ScannedLines int                 `json:"scanned_lines"`
	MatchCount   int                 `json:"match_count"`
	SampleIPs    []string            `json:"sample_ips"`
	Samples      []protocol.Evidence `json:"samples"`
	ReplayedAt   int64               `json:"replayed_at,omitempty"`
}

func toAIDraft(d store.AIDraft) AIDraft {
	out := AIDraft{
		ID:         d.ID,
		Status:     d.Status,
		Rule:       d.Rule,
		Summary:    d.Summary,
		CreatedBy:  d.CreatedBy,
		CreatedAt:  d.CreatedAt,
		ReviewedBy: d.ReviewedBy,
		ReviewedAt: d.ReviewedAt,
		RuleID:     d.RuleID,
	}
	if d.Replay != nil {
		replay := toDraftReplay(*d.Replay)
		out.Replay = &replay
	}
	return out
}

func toAIDrafts(in []store.AIDraft) []AIDraft {
	if in == nil {
		return nil
	}
	out := make([]AIDraft, len(in))
	for i, d := range in {
		out[i] = toAIDraft(d)
	}
	return out
}

func toDraftReplay(r store.DraftReplay) DraftReplay {
	return DraftReplay{
		ScannedLines: r.ScannedLines,
		MatchCount:   r.MatchCount,
		SampleIPs:    r.SampleIPs,
		Samples:      r.Samples,
		ReplayedAt:   r.ReplayedAt,
	}
}

// CreateAIDraftInput describes a pending AI draft creation. Review state and
// replay results are never accepted from callers.
type CreateAIDraftInput struct {
	Rule      protocol.Rule
	Summary   string
	CreatedBy string
}

// AIDraftReplayRequest selects either an online agent (ServerID) or
// center-side sample logs (SampleLogs). Exactly one must be provided.
type AIDraftReplayRequest struct {
	ServerID   string
	SampleLogs []string
}

// AIDraftDryrunner executes a rule dryrun for draft replay. *AIBackend
// implements it.
type AIDraftDryrunner interface {
	DryrunRule(ctx context.Context, req ai.DryrunRequest) (engine.ReplayResult, error)
}

// AIDraftServiceOptions configures AIDraftService.
type AIDraftServiceOptions struct {
	Dryrun AIDraftDryrunner
	Now    func() int64
	Logger Logger
}

// AIDraftService owns AI draft creation, listing, lookup, and replay
// persistence. It only ever creates pending drafts and rejects replay storage
// on non-pending drafts.
type AIDraftService struct {
	serviceBase
	dryrun AIDraftDryrunner
	now    func() int64
}

// NewAIDraftService constructs an AIDraftService. A nil logger uses the
// default logger; a nil Now uses protocol.NowMS.
func NewAIDraftService(st *store.Store, opts AIDraftServiceOptions) *AIDraftService {
	if isnil.IsNil(opts.Dryrun) {
		opts.Dryrun = nil
	}
	now := opts.Now
	if now == nil {
		now = protocol.NowMS
	}
	return &AIDraftService{
		serviceBase: newServiceBase(st, opts.Logger),
		dryrun:      opts.Dryrun,
		now:         now,
	}
}

func (s *AIDraftService) conn() (*store.Store, error) {
	if s == nil || s.store == nil {
		return nil, internalError(errors.New("application: store is not configured"))
	}
	return s.store, nil
}

func (s *AIDraftService) nowMS() int64 {
	if s != nil && s.now != nil {
		return s.now()
	}
	return protocol.NowMS()
}

func aiDraftConflict(err error) error {
	return &apperr.Error{Code: protocol.ErrCodeConflict, Cause: err}
}

// CreateDraft stores a pending AI draft. Review fields and replay results are
// always cleared; this method can never create an approved or rejected draft.
func (s *AIDraftService) CreateDraft(ctx context.Context, input CreateAIDraftInput) (AIDraft, error) {
	st, err := s.conn()
	if err != nil {
		return AIDraft{}, err
	}
	createdBy := input.CreatedBy
	if strings.TrimSpace(createdBy) == "" {
		createdBy = ai.DefaultDraftCreatedBy
	}
	created, err := st.CreateAIDraft(ctx, store.AIDraft{
		Status:    store.DraftStatusPending,
		Rule:      input.Rule,
		Summary:   input.Summary,
		CreatedBy: createdBy,
	})
	if err != nil {
		return AIDraft{}, mapStoreError(err)
	}
	if created.Status != store.DraftStatusPending {
		return AIDraft{}, errors.New("ai: created draft is not pending")
	}
	return toAIDraft(created), nil
}

// ListDrafts lists AI drafts, newest first. Status, when non-empty, filters by
// exact draft status.
func (s *AIDraftService) ListDrafts(ctx context.Context, status string, limit, offset int) ([]AIDraft, error) {
	st, err := s.conn()
	if err != nil {
		return nil, err
	}
	status = strings.TrimSpace(status)
	if status != "" {
		if err := store.ValidateDraftStatus(status); err != nil {
			return nil, &protocol.ValidationError{Message: err.Error()}
		}
	}
	if limit < 0 {
		return nil, &protocol.ValidationError{Message: "limit must not be negative"}
	}
	if offset < 0 {
		return nil, &protocol.ValidationError{Message: "offset must not be negative"}
	}
	drafts, err := st.ListAIDrafts(ctx, store.AIDraftFilter{Status: status, Limit: limit, Offset: offset})
	if err != nil {
		return nil, mapStoreError(err)
	}
	return toAIDrafts(drafts), nil
}

// GetDraft returns one AI draft. Missing drafts return ErrAIDraftNotFound.
func (s *AIDraftService) GetDraft(ctx context.Context, id string) (AIDraft, error) {
	st, err := s.conn()
	if err != nil {
		return AIDraft{}, err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return AIDraft{}, ErrAIDraftNotFound
	}
	draft, err := st.GetAIDraft(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AIDraft{}, fmt.Errorf("%w: %s", ErrAIDraftNotFound, id)
		}
		return AIDraft{}, mapStoreError(err)
	}
	return toAIDraft(draft), nil
}

// Replay runs a pending draft's rule against an online agent's recent logs or
// center-side sample logs without enforcing anything, then persists the replay
// result on the draft.
func (s *AIDraftService) Replay(ctx context.Context, draftID string, req AIDraftReplayRequest) (DraftReplay, error) {
	draft, err := s.GetDraft(ctx, draftID)
	if err != nil {
		return DraftReplay{}, err
	}
	if draft.Status != store.DraftStatusPending {
		return DraftReplay{}, aiDraftConflict(fmt.Errorf("%w: draft %s is %s", store.ErrDraftNotPending, draft.ID, draft.Status))
	}
	serverID := strings.TrimSpace(req.ServerID)
	logs := req.SampleLogs
	hasServer := serverID != ""
	hasLogs := len(logs) > 0
	if hasServer && hasLogs {
		return DraftReplay{}, &protocol.ValidationError{Message: "provide exactly one of server_id or sample_logs"}
	}
	if !hasServer && !hasLogs {
		return DraftReplay{}, &protocol.ValidationError{Message: "server_id or non-empty sample_logs is required"}
	}

	dry := ai.DryrunRequest{
		Rule:     draft.Rule,
		DraftID:  draft.ID,
		MaxLines: protocol.MaxDryrunLines,
	}
	if hasServer {
		if len(serverID) > maxAIDraftFilterIDBytes {
			return DraftReplay{}, &protocol.ValidationError{Message: "server_id is too long"}
		}
		dry.ServerID = serverID
	} else {
		if len(logs) > protocol.MaxDryrunLines {
			return DraftReplay{}, &protocol.ValidationError{Message: fmt.Sprintf("sample_logs must not exceed %d lines", protocol.MaxDryrunLines)}
		}
		for _, line := range logs {
			if len(line) > parser.MaxLineBytes {
				return DraftReplay{}, &protocol.ValidationError{Message: fmt.Sprintf("sample_logs lines must not exceed %d bytes", parser.MaxLineBytes)}
			}
		}
		dry.SampleLogs = append([]string(nil), logs...)
	}
	if s == nil || isnil.IsNil(s.dryrun) {
		return DraftReplay{}, internalError(errors.New("application: AI draft dryrun is not configured"))
	}

	res, err := s.dryrun.DryrunRule(ctx, dry)
	if err != nil {
		return DraftReplay{}, err
	}
	if res.ScannedLines < 0 || res.MatchCount < 0 {
		return DraftReplay{}, errors.New("ai: replay returned negative counts")
	}
	if res.MatchCount > res.ScannedLines {
		return DraftReplay{}, errors.New("ai: replay match_count exceeds scanned_lines")
	}
	sampleIPs := make([]string, 0, len(res.SampleIPs))
	for _, ip := range res.SampleIPs {
		if err := protocol.ValidateIP(ip); err != nil {
			return DraftReplay{}, fmt.Errorf("ai: replay sample ip: %w", err)
		}
		sampleIPs = append(sampleIPs, ip)
	}
	samples := make([]protocol.Evidence, 0, len(res.Samples))
	for _, sample := range res.Samples {
		if err := sample.Validate(); err != nil {
			return DraftReplay{}, fmt.Errorf("ai: replay sample: %w", err)
		}
		if sample.Fields == nil {
			sample.Fields = map[string]string{}
		}
		samples = append(samples, sample)
	}
	replay := store.DraftReplay{
		ScannedLines: res.ScannedLines,
		MatchCount:   res.MatchCount,
		SampleIPs:    sampleIPs,
		Samples:      samples,
		ReplayedAt:   s.nowMS(),
	}
	saved, err := s.store.SaveDraftReplay(ctx, draft.ID, replay)
	if err != nil {
		if errors.Is(err, store.ErrDraftNotPending) {
			return DraftReplay{}, aiDraftConflict(err)
		}
		return DraftReplay{}, mapStoreError(err)
	}
	if saved.Replay != nil {
		return toDraftReplay(*saved.Replay), nil
	}
	return toDraftReplay(replay), nil
}
