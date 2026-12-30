package application

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/isnil"
	"github.com/fugare/fugare/internal/outbox"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// SaveLogSourcesInput describes saving a server's desired log source list.
type SaveLogSourcesInput struct {
	ServerID string
	Sources  []protocol.LogSource
	Actor    string
	RemoteIP string
}

// LogSourceService saves center-managed log source configuration for servers.
// The server write and audit entry run in one transaction; log sources are
// published only after commit.
type LogSourceService struct {
	serviceBase
	publisher LogSourcePublisher
}

// NewLogSourceService constructs a LogSourceService. publisher and logger may
// be nil.
func NewLogSourceService(st *store.Store, publisher LogSourcePublisher, logger Logger) *LogSourceService {
	if isnil.IsNil(publisher) {
		publisher = nil
	}
	return &LogSourceService{
		serviceBase: newServiceBase(st, logger),
		publisher:   publisher,
	}
}

func mapLogSourceError(err error) error {
	if err == nil {
		return nil
	}
	var appErr *apperr.Error
	if errors.As(err, &appErr) {
		return err
	}
	switch {
	case protocol.IsValidationError(err):
		return validationError(err)
	case errors.Is(err, sql.ErrNoRows):
		return notFoundError("server not found", err)
	default:
		return internalError(err)
	}
}

// Save validates and stores the desired log source list for input.ServerID,
// writes the log_sources.update audit entry in the same transaction, and
// publishes log sources after commit. A publish failure is logged and still
// returns the saved server's log source view with a nil error.
func (s *LogSourceService) Save(ctx context.Context, input SaveLogSourcesInput) (LogSourceView, error) {
	serverID := strings.TrimSpace(input.ServerID)
	if serverID == "" {
		return LogSourceView{}, notFoundError("server not found", sql.ErrNoRows)
	}

	var (
		saved    store.Server
		outboxID int64
	)
	err := s.withTx(ctx, func(tx *store.Tx) error {
		srv, err := tx.GetServer(ctx, serverID)
		if err != nil {
			return mapLogSourceError(err)
		}
		if !srv.LogSourcesSupported {
			return unsupportedError("agent does not support log sources; upgrade the agent", nil)
		}
		if input.Sources == nil {
			return validationErrorf("sources is required")
		}
		sources := input.Sources
		if err := (protocol.LogSourcesConfig{Revision: 1, Sources: sources}).Validate(); err != nil {
			return validationError(err)
		}
		out, err := tx.SaveServerLogSources(ctx, serverID, sources)
		if err != nil {
			return mapLogSourceError(err)
		}
		detail := fmt.Sprintf("revision=%d sources=%d", out.LogSourcesDesiredRevision, len(out.LogSourcesDesired))
		if err := appendAuditTx(ctx, tx, audit.Record{
			Actor:      input.Actor,
			RemoteIP:   input.RemoteIP,
			Action:     audit.AuditActionLogSourcesUpdate,
			TargetType: audit.AuditTargetServer,
			TargetID:   serverID,
			Detail:     detail,
		}); err != nil {
			return err
		}
		if !isnil.IsNil(s.publisher) {
			id, err := s.enqueueOutboxTx(ctx, tx, store.OutboxKindLogSources, serverID)
			if err != nil {
				return err
			}
			outboxID = id
		}
		saved = out
		return nil
	})
	if err != nil {
		return LogSourceView{}, err
	}
	outbox.PublishLogSourcesOnce(ctx, s.store, outboxID, s.publisher, s.logger, serverID)
	return BuildLogSourceView(toServer(saved)), nil
}
