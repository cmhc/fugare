// Package application implements the center's write use cases. Each use case
// runs its business write and audit entry in a single store transaction and
// only publishes policy or log source changes after the transaction commits.
// Publish failures are logged and never turn an already-committed write into
// an error.
package application

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/audit"
	"github.com/fugare/fugare/internal/isnil"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// Sentinel error categories returned by application services so API handlers
// can map them to fixed protocol error codes. They are regular apperr sentinels
// that match by protocol code.
var (
	ErrValidation             = &apperr.Error{Code: protocol.ErrCodeValidationError, Message: "validation failed"}
	ErrConflict               = &apperr.Error{Code: protocol.ErrCodeConflict, Message: "conflict"}
	ErrNotFound               = &apperr.Error{Code: protocol.ErrCodeNotFound, Message: "not found"}
	ErrWhitelistProtected     = &apperr.Error{Code: protocol.ErrCodeWhitelistProtected, Message: "ip is protected by loopback or global whitelist"}
	ErrLogSourcesUnsupported  = &apperr.Error{Code: protocol.ErrCodeLogSourcesUnsupported, Message: "log sources unsupported"}
	ErrCurrentPasswordInvalid = &apperr.Error{Code: protocol.ErrCodeCurrentPasswordInvalid, Message: "current password is invalid"}
	ErrUnauthenticated        = &apperr.Error{Code: protocol.ErrCodeUnauthenticated, Message: "authentication required"}
	ErrInternal               = &apperr.Error{Code: protocol.ErrCodeInternal, Message: "internal server error"}
)

func validationError(err error) error {
	if err == nil {
		return nil
	}
	return apperr.Wrap(protocol.ErrCodeValidationError, err.Error(), err)
}

func validationErrorf(format string, args ...any) error {
	return &apperr.Error{Code: protocol.ErrCodeValidationError, Message: fmt.Sprintf(format, args...)}
}

func conflictError(message string, cause error) error {
	return apperr.Wrap(protocol.ErrCodeConflict, message, cause)
}

func notFoundError(message string, cause error) error {
	return apperr.Wrap(protocol.ErrCodeNotFound, message, cause)
}

func unsupportedError(message string, cause error) error {
	return apperr.Wrap(protocol.ErrCodeLogSourcesUnsupported, message, cause)
}

func internalError(err error) error {
	return &apperr.Error{Code: protocol.ErrCodeInternal, Cause: err}
}

// mapStoreError translates store failures into the shared application error
// model. Application errors keep their code; unexpected store failures become
// INTERNAL, matching the HTTP contract for write use cases.
func mapStoreError(err error) error {
	if err == nil {
		return nil
	}
	var appErr *apperr.Error
	if errors.As(err, &appErr) {
		return err
	}
	return internalError(err)
}

// IsSQLiteBusy reports whether err or its cause chain is a SQLite busy/locked
// failure. Transport callers use it to keep the retryable SQLITE_BUSY ack code
// without importing the store package.
func IsSQLiteBusy(err error) bool {
	return store.IsBusy(err)
}

// Logger is the minimal logging interface used for post-commit publish
// failures.
type Logger interface {
	Printf(format string, args ...any)
}

// PolicyPublisher is the narrow policy publishing surface needed by the rule
// and settings services. *hub.Hub implements it.
type PolicyPublisher interface {
	PublishPolicy(ctx context.Context) error
}

var errOutboxPublisherMissing = errors.New("application: outbox publisher is not configured")

type PolicyPublisherFunc func(ctx context.Context) error

// PublishPolicy calls f. A nil function is treated as a missing publisher so
// callers never acknowledge an outbox row that was not delivered.
func (f PolicyPublisherFunc) PublishPolicy(ctx context.Context) error {
	if f == nil {
		return errOutboxPublisherMissing
	}
	return f(ctx)
}

// LogSourcePublisher is the narrow log source publishing surface needed by the
// log source service. *hub.Hub implements it.
type LogSourcePublisher interface {
	PublishLogSources(ctx context.Context, serverID string) error
}

type serviceBase struct {
	store  *store.Store
	logger Logger
}

func newServiceBase(st *store.Store, logger Logger) serviceBase {
	if isnil.IsNil(logger) {
		logger = log.Default()
	}
	return serviceBase{store: st, logger: logger}
}

// withTx runs fn inside a store transaction. Application errors keep their
// sentinel category; unexpected store errors become ErrInternal.
func (b serviceBase) withTx(ctx context.Context, fn func(tx *store.Tx) error) error {
	if b.store == nil {
		return internalError(errors.New("application: store is not configured"))
	}
	if err := b.store.WithTx(ctx, fn); err != nil {
		return mapStoreError(err)
	}
	return nil
}

func (b serviceBase) logf(format string, args ...any) {
	logger := b.logger
	if isnil.IsNil(logger) {
		logger = log.Default()
	}
	logger.Printf(format, args...)
}

func (b serviceBase) enqueueOutboxTx(ctx context.Context, tx *store.Tx, kind, serverID string) (int64, error) {
	id, err := tx.EnqueueOutbox(ctx, kind, serverID)
	if err != nil {
		return 0, internalError(err)
	}
	return id, nil
}

// appendAuditTx writes one audit entry using tx, passing Actor and RemoteIP
// through unchanged.
func appendAuditTx(ctx context.Context, tx *store.Tx, record audit.Record) error {
	if _, err := tx.AppendAudit(ctx, store.AuditEntry{
		Actor:      record.Actor,
		Action:     record.Action,
		TargetType: record.TargetType,
		TargetID:   record.TargetID,
		Detail:     record.Detail,
		RemoteIP:   record.RemoteIP,
	}); err != nil {
		return internalError(err)
	}
	return nil
}
