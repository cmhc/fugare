package application

import (
	"context"
	"errors"
	"github.com/fugare/fugare/internal/isnil"
	"strings"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
)

// LogSourceServerReader reads the server record that carries the desired log
// source config and capability flags. *ServerLifecycleService implements it.
type LogSourceServerReader interface {
	GetServer(ctx context.Context, serverID string) (Server, error)
}

// LogSourceTransport is the narrow agent transport port used by log source
// publication. *hub.Hub implements it. Callers must hold the shared
// SyncCoordinator while invoking these primitives so reads and enqueueing stay
// ordered with sync_done delivery.
type LogSourceTransport interface {
	// SyncedServers returns the server ids of online connections that
	// completed the hello -> report_state -> sync_done handshake.
	SyncedServers() []string
	// SendReliable enqueues an already built reliable envelope on serverID's
	// synced connection and returns an error when delivery cannot be queued.
	SendReliable(serverID string, env protocol.Envelope) error
}

// LogSourcePublishService owns log source publication: it reads the server's
// desired revision and capability, builds and validates the log source config,
// and enqueues it reliably to the online synced agent, all inside the shared
// SyncCoordinator serial domain. Saving the desired config remains the source
// of truth; skipping delivery never discards it.
type LogSourcePublishService struct {
	serviceBase
	servers   LogSourceServerReader
	transport LogSourceTransport
	coord     *SyncCoordinator
	clock     func() int64
}

// NewLogSourcePublishService constructs a LogSourcePublishService. A nil clock
// defaults to protocol.NowMS and a nil logger defaults to log.Default().
func NewLogSourcePublishService(servers LogSourceServerReader, transport LogSourceTransport, coordinator *SyncCoordinator, clock func() int64, logger Logger) *LogSourcePublishService {
	if clock == nil {
		clock = protocol.NowMS
	}
	if isnil.IsNil(servers) {
		servers = nil
	}
	if isnil.IsNil(transport) {
		transport = nil
	}
	if isnil.IsNil(logger) {
		logger = nil
	}
	return &LogSourcePublishService{
		serviceBase: newServiceBase(nil, logger),
		servers:     servers,
		transport:   transport,
		coord:       coordinator,
		clock:       clock,
	}
}

func logSourcePublishError(message string, err error) error {
	code := protocol.ErrCodeInternal
	if protocol.IsValidationError(err) {
		code = protocol.ErrCodeValidationError
	} else if apperr.Code(err) == protocol.ErrCodeSQLiteBusy || IsSQLiteBusy(err) {
		code = protocol.ErrCodeSQLiteBusy
	}
	return &apperr.Error{Code: code, Message: message, Cause: err}
}

func (s *LogSourcePublishService) isSynced(serverID string) bool {
	if s.transport == nil {
		return false
	}
	for _, id := range s.transport.SyncedServers() {
		if id == serverID {
			return true
		}
	}
	return false
}

// PublishLogSources delivers the stored desired log source config to serverID
// when its agent supports log sources and is online and synced. When the agent
// is offline, unsynced, or the stored config is invalid nothing is enqueued and
// nil is returned; the latest revision is delivered after sync_done or once
// the config is repaired. An unsupported agent returns ErrLogSourcesUnsupported.
// Enqueue failures are returned so the outbox keeps the task pending for retry,
// without discarding the stored config.
func (s *LogSourcePublishService) PublishLogSources(ctx context.Context, serverID string) error {
	if s == nil {
		return errors.New("application: nil receiver")
	}
	serverID = strings.TrimSpace(serverID)
	if serverID == "" {
		return validationErrorf("server_id is required")
	}
	if s.servers == nil {
		return internalError(errors.New("application: log source server reader is not configured"))
	}
	return s.coord.WithLock(func() error {
		srv, err := s.servers.GetServer(ctx, serverID)
		if err != nil {
			if apperr.Code(err) == protocol.ErrCodeNotFound {
				return err
			}
			return logSourcePublishError("load server", err)
		}
		if !srv.LogSourcesSupported {
			return unsupportedError("agent does not support log sources; upgrade the agent", nil)
		}
		if srv.LogSourcesDesiredRevision <= 0 {
			return nil
		}
		if !s.isSynced(serverID) {
			return nil
		}
		cfg := protocol.LogSourcesConfig{
			Revision: srv.LogSourcesDesiredRevision,
			Sources:  srv.LogSourcesDesired,
		}
		if err := cfg.Validate(); err != nil {
			s.logf("application: invalid log sources for %s: %v", serverID, err)
			return nil
		}
		env, err := protocol.NewEnvelope(protocol.TypeLogSources, protocol.NewID(), serverID, s.clock(), cfg)
		if err != nil {
			s.logf("application: build log_sources envelope for %s: %v", serverID, err)
			return nil
		}
		if err := s.transport.SendReliable(serverID, env); err != nil {
			s.logf("application: enqueue log_sources for %s: %v", serverID, err)
			return logSourcePublishError("enqueue log sources", err)
		}
		return nil
	})
}
