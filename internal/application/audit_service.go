package application

import (
	"context"
	"errors"

	"github.com/fugare/fugare/internal/store"
)

// AuditService records standalone audit entries that are not tied to another
// state change (for example a relayed agent update or an update apply request).
type AuditService struct {
	serviceBase
}

func NewAuditService(st *store.Store, logger Logger) *AuditService {
	return &AuditService{serviceBase: newServiceBase(st, logger)}
}

func (s *AuditService) Append(ctx context.Context, entry AuditEntry) error {
	if s.store == nil {
		return internalError(errors.New("application: store is not configured"))
	}
	if _, err := s.store.AppendAudit(ctx, store.AuditEntry{
		ID:         entry.ID,
		TS:         entry.TS,
		Actor:      entry.Actor,
		Action:     entry.Action,
		TargetType: entry.TargetType,
		TargetID:   entry.TargetID,
		Detail:     entry.Detail,
		RemoteIP:   entry.RemoteIP,
	}); err != nil {
		return internalError(err)
	}
	return nil
}
