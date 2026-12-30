package application

import (
	"context"
	"database/sql"
	"errors"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// AuditEntry is one row of the administrative audit log returned by
// QueryService.
type AuditEntry struct {
	ID         int64  `json:"id"`
	TS         int64  `json:"ts"`
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	TargetType string `json:"target_type,omitempty"`
	TargetID   string `json:"target_id,omitempty"`
	Detail     string `json:"detail,omitempty"`
	RemoteIP   string `json:"remote_ip,omitempty"`
}

// AuditFilter selects and paginates audit entries. SinceMS and UntilMS are
// inclusive Unix millisecond bounds; zero means unbounded.
type AuditFilter struct {
	Actor      string
	Action     string
	TargetType string
	TargetID   string
	SinceMS    int64
	UntilMS    int64
	Limit      int
	Offset     int
}

// EventFilter selects and paginates events. String fields match exact column
// values when non-empty. SinceMS and UntilMS are inclusive Unix millisecond
// bounds; zero means unbounded.
type EventFilter struct {
	ServerID string
	Kind     string
	RuleID   string
	IP       string
	SinceMS  int64
	UntilMS  int64
	Limit    int
	Offset   int
}

// DecisionFilter selects and paginates decisions. SinceMS and UntilMS are
// inclusive Unix millisecond bounds on created_at; zero means unbounded.
type DecisionFilter struct {
	ServerID string
	Scope    string
	Status   string
	Source   string
	Action   string
	RuleID   string
	IP       string
	SinceMS  int64
	UntilMS  int64
	Limit    int
	Offset   int
}

func toStoreAuditFilter(f AuditFilter) store.AuditFilter {
	return store.AuditFilter{
		Actor:      f.Actor,
		Action:     f.Action,
		TargetType: f.TargetType,
		TargetID:   f.TargetID,
		SinceMS:    f.SinceMS,
		UntilMS:    f.UntilMS,
		Limit:      f.Limit,
		Offset:     f.Offset,
	}
}

func toStoreEventFilter(f EventFilter) store.EventFilter {
	return store.EventFilter{
		ServerID: f.ServerID,
		Kind:     f.Kind,
		RuleID:   f.RuleID,
		IP:       f.IP,
		SinceMS:  f.SinceMS,
		UntilMS:  f.UntilMS,
		Limit:    f.Limit,
		Offset:   f.Offset,
	}
}

func toStoreDecisionFilter(f DecisionFilter) store.DecisionFilter {
	return store.DecisionFilter{
		ServerID: f.ServerID,
		Scope:    f.Scope,
		Status:   f.Status,
		Source:   f.Source,
		Action:   f.Action,
		RuleID:   f.RuleID,
		IP:       f.IP,
		SinceMS:  f.SinceMS,
		UntilMS:  f.UntilMS,
		Limit:    f.Limit,
		Offset:   f.Offset,
	}
}

func toAuditEntry(e store.AuditEntry) AuditEntry {
	return AuditEntry{
		ID:         e.ID,
		TS:         e.TS,
		Actor:      e.Actor,
		Action:     e.Action,
		TargetType: e.TargetType,
		TargetID:   e.TargetID,
		Detail:     e.Detail,
		RemoteIP:   e.RemoteIP,
	}
}

// QueryService provides every read used by the HTTP API. Keeping reads behind
// an application service means handlers never touch *store.Store directly and
// not-found/store errors are translated once into the shared application error
// model.
type QueryService struct {
	store *store.Store
}

func NewQueryService(st *store.Store) *QueryService {
	return &QueryService{store: st}
}

func (q *QueryService) conn() (*store.Store, error) {
	if q == nil || q.store == nil {
		return nil, internalError(errors.New("application: store is not configured"))
	}
	return q.store, nil
}

func notFoundOrInternal(err error, message string) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrRuleNotFound) || errors.Is(err, store.ErrDecisionNotFound) {
		return notFoundError(message, err)
	}
	return internalError(err)
}

func (q *QueryService) ListServers(ctx context.Context) ([]Server, error) {
	st, err := q.conn()
	if err != nil {
		return nil, err
	}
	out, err := st.ListServers(ctx)
	if err != nil {
		return nil, internalError(err)
	}
	return toServers(out), nil
}

// GetServer returns one server or a not-found application error.
func (q *QueryService) GetServer(ctx context.Context, id string) (Server, error) {
	st, err := q.conn()
	if err != nil {
		return Server{}, err
	}
	out, err := st.GetServer(ctx, id)
	if err != nil {
		return Server{}, notFoundOrInternal(err, "server not found")
	}
	return toServer(out), nil
}

// GetLogSourceView returns the log source control view for one server or a
// not-found application error.
func (q *QueryService) GetLogSourceView(ctx context.Context, id string) (LogSourceView, error) {
	srv, err := q.GetServer(ctx, id)
	if err != nil {
		return LogSourceView{}, err
	}
	return BuildLogSourceView(srv), nil
}

func (q *QueryService) ListEnrollmentTokens(ctx context.Context) ([]EnrollmentToken, error) {
	st, err := q.conn()
	if err != nil {
		return nil, err
	}
	out, err := st.ListEnrollmentTokens(ctx)
	if err != nil {
		return nil, internalError(err)
	}
	return toEnrollmentTokens(out), nil
}

// GetEnrollmentToken returns one enrollment token or a not-found error.
func (q *QueryService) GetEnrollmentToken(ctx context.Context, id string) (EnrollmentToken, error) {
	st, err := q.conn()
	if err != nil {
		return EnrollmentToken{}, err
	}
	out, err := st.GetEnrollmentToken(ctx, id)
	if err != nil {
		return EnrollmentToken{}, notFoundOrInternal(err, "enrollment token not found")
	}
	return toEnrollmentToken(out), nil
}

func (q *QueryService) GetSettings(ctx context.Context) (Settings, error) {
	st, err := q.conn()
	if err != nil {
		return Settings{}, err
	}
	out, err := st.GetSettings(ctx)
	if err != nil {
		return Settings{}, internalError(err)
	}
	return toSettings(out), nil
}

func (q *QueryService) ListRules(ctx context.Context) ([]protocol.Rule, error) {
	st, err := q.conn()
	if err != nil {
		return nil, err
	}
	out, err := st.ListRules(ctx)
	if err != nil {
		return nil, internalError(err)
	}
	return out, nil
}

// GetRule returns one rule or a not-found error.
func (q *QueryService) GetRule(ctx context.Context, id string) (protocol.Rule, error) {
	st, err := q.conn()
	if err != nil {
		return protocol.Rule{}, err
	}
	out, err := st.GetRule(ctx, id)
	if err != nil {
		return protocol.Rule{}, notFoundOrInternal(err, "rule not found")
	}
	return out, nil
}

func (q *QueryService) ListRuleVersions(ctx context.Context, id string) ([]RuleVersion, error) {
	st, err := q.conn()
	if err != nil {
		return nil, err
	}
	out, err := st.ListRuleVersions(ctx, id)
	if err != nil {
		return nil, notFoundOrInternal(err, "rule not found")
	}
	return toRuleVersions(out), nil
}

func (q *QueryService) CountDecisions(ctx context.Context, filter DecisionFilter) (int64, error) {
	st, err := q.conn()
	if err != nil {
		return 0, err
	}
	out, err := st.CountDecisions(ctx, toStoreDecisionFilter(filter))
	if err != nil {
		return 0, internalError(err)
	}
	return out, nil
}

// GetDecision returns one decision or a not-found application error.
func (q *QueryService) GetDecision(ctx context.Context, id string) (protocol.Decision, error) {
	st, err := q.conn()
	if err != nil {
		return protocol.Decision{}, err
	}
	out, err := st.GetDecision(ctx, id)
	if err != nil {
		return protocol.Decision{}, notFoundOrInternal(err, "decision not found")
	}
	return out, nil
}

func (q *QueryService) ListDecisions(ctx context.Context, filter DecisionFilter) ([]protocol.Decision, error) {
	st, err := q.conn()
	if err != nil {
		return nil, err
	}
	out, err := st.ListDecisions(ctx, toStoreDecisionFilter(filter))
	if err != nil {
		return nil, internalError(err)
	}
	return out, nil
}

func (q *QueryService) CountEvents(ctx context.Context, filter EventFilter) (int64, error) {
	st, err := q.conn()
	if err != nil {
		return 0, err
	}
	out, err := st.CountEvents(ctx, toStoreEventFilter(filter))
	if err != nil {
		return 0, internalError(err)
	}
	return out, nil
}

func (q *QueryService) ListEvents(ctx context.Context, filter EventFilter) ([]protocol.Event, error) {
	st, err := q.conn()
	if err != nil {
		return nil, err
	}
	out, err := st.ListEvents(ctx, toStoreEventFilter(filter))
	if err != nil {
		return nil, internalError(err)
	}
	return out, nil
}

// GetEvent returns one event or a not-found error.
func (q *QueryService) GetEvent(ctx context.Context, id string) (protocol.Event, error) {
	st, err := q.conn()
	if err != nil {
		return protocol.Event{}, err
	}
	out, err := st.GetEvent(ctx, id)
	if err != nil {
		return protocol.Event{}, notFoundOrInternal(err, "event not found")
	}
	return out, nil
}

func (q *QueryService) Overview(ctx context.Context, nowMS int64) (Overview, error) {
	st, err := q.conn()
	if err != nil {
		return Overview{}, err
	}
	out, err := st.Overview(ctx, nowMS)
	if err != nil {
		return Overview{}, internalError(err)
	}
	return toOverview(out), nil
}

func (q *QueryService) CountAudit(ctx context.Context, filter AuditFilter) (int64, error) {
	st, err := q.conn()
	if err != nil {
		return 0, err
	}
	out, err := st.CountAudit(ctx, toStoreAuditFilter(filter))
	if err != nil {
		return 0, internalError(err)
	}
	return out, nil
}

func (q *QueryService) ListAudit(ctx context.Context, filter AuditFilter) ([]AuditEntry, error) {
	st, err := q.conn()
	if err != nil {
		return nil, err
	}
	out, err := st.ListAudit(ctx, toStoreAuditFilter(filter))
	if err != nil {
		return nil, internalError(err)
	}
	entries := make([]AuditEntry, 0, len(out))
	for _, e := range out {
		entries = append(entries, toAuditEntry(e))
	}
	return entries, nil
}
