package application

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// ErrAgentAuthFailed is returned when an agent bearer token is missing or does
// not match an enrolled server.
var ErrAgentAuthFailed = &apperr.Error{
	Code:    protocol.ErrCodeAgentAuthFailed,
	Message: "invalid agent token",
}

// ServerLifecycleService owns agent authentication, hello/report_state
// persistence, connection presence updates (offline/online and last_seen) and
// server capability queries.
type ServerLifecycleService struct {
	serviceBase
}

// NewServerLifecycleService constructs a ServerLifecycleService. logger may be
// nil.
func NewServerLifecycleService(st *store.Store, logger Logger) *ServerLifecycleService {
	return &ServerLifecycleService{serviceBase: newServiceBase(st, logger)}
}

func (s *ServerLifecycleService) configuredStore() (*store.Store, error) {
	if s == nil || s.store == nil {
		return nil, internalError(errors.New("application: store is not configured"))
	}
	return s.store, nil
}

// AuthenticateAgentToken resolves the plaintext per-server agent bearer token
// to the enrolled server. Empty, unknown, or invalid tokens return an
// AGENT_AUTH_FAILED application error; other storage failures are internal.
func (s *ServerLifecycleService) AuthenticateAgentToken(ctx context.Context, token string) (Server, error) {
	if strings.TrimSpace(token) == "" {
		return Server{}, apperr.Wrap(protocol.ErrCodeAgentAuthFailed, "invalid agent token", store.ErrInvalidAgentToken)
	}
	st, err := s.configuredStore()
	if err != nil {
		return Server{}, err
	}
	srv, err := st.GetServerByAgentToken(ctx, token)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrInvalidAgentToken) {
			return Server{}, apperr.Wrap(protocol.ErrCodeAgentAuthFailed, "invalid agent token", err)
		}
		return Server{}, mapStoreError(err)
	}
	return toServer(srv), nil
}

// UpdateHello validates and records an agent hello: hostname, version, OS,
// arch, enforcer mode, last_seen_at, and marks the server online.
func (s *ServerLifecycleService) UpdateHello(ctx context.Context, serverID string, hello protocol.AgentHello) error {
	if err := hello.Validate(); err != nil {
		return validationError(err)
	}
	st, err := s.configuredStore()
	if err != nil {
		return err
	}
	if err := st.UpdateServerHello(ctx, serverID, hello); err != nil {
		return mapServerLifecycleError("server not found", err)
	}
	return nil
}

// UpdateReportState validates and records a report_state payload: hostname,
// version, enforcer mode, active bans, paused rules, queue depth, online flag,
// capabilities, nginx logs, log source status, and last_seen_at.
func (s *ServerLifecycleService) UpdateReportState(ctx context.Context, serverID string, state protocol.ReportState) error {
	if err := state.Validate(); err != nil {
		return validationError(err)
	}
	st, err := s.configuredStore()
	if err != nil {
		return err
	}
	if err := st.UpdateServerState(ctx, serverID, state); err != nil {
		return mapServerLifecycleError("server not found", err)
	}
	return nil
}

// MarkOffline marks the server offline immediately while preserving its
// last_seen_at value.
func (s *ServerLifecycleService) MarkOffline(ctx context.Context, serverID string) error {
	st, err := s.configuredStore()
	if err != nil {
		return err
	}
	if err := st.SetServerOffline(ctx, serverID); err != nil {
		return mapServerLifecycleError("server not found", err)
	}
	return nil
}

// MarkOnline refreshes last_seen_at and marks the server online. It is used
// when a stale offline write races with a newly attached connection.
func (s *ServerLifecycleService) MarkOnline(ctx context.Context, serverID string) error {
	st, err := s.configuredStore()
	if err != nil {
		return err
	}
	if err := st.UpdateServerLastSeen(ctx, serverID); err != nil {
		return mapServerLifecycleError("server not found", err)
	}
	return nil
}

// GetServer returns one enrolled server and its reported capabilities, or a
// NOT_FOUND application error when the server does not exist.
func (s *ServerLifecycleService) GetServer(ctx context.Context, serverID string) (Server, error) {
	if strings.TrimSpace(serverID) == "" {
		return Server{}, validationErrorf("server_id is required")
	}
	st, err := s.configuredStore()
	if err != nil {
		return Server{}, err
	}
	srv, err := st.GetServer(ctx, serverID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Server{}, notFoundError("server not found", err)
		}
		return Server{}, mapStoreError(err)
	}
	return toServer(srv), nil
}

func mapServerLifecycleError(notFoundMessage string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return notFoundError(notFoundMessage, err)
	}
	return mapStoreError(err)
}
