package application

import (
	"context"
	"errors"
	"strings"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

// EnrollmentService consumes one-time enrollment tokens and creates the
// enrolled server with its one-time plaintext agent token.
type EnrollmentService struct {
	serviceBase
}

// NewEnrollmentService constructs an EnrollmentService. logger may be nil.
func NewEnrollmentService(st *store.Store, logger Logger) *EnrollmentService {
	return &EnrollmentService{serviceBase: newServiceBase(st, logger)}
}

// ConsumeToken validates the enrollment request, consumes a one-time
// enrollment token, creates the server and its per-server 32-byte agent token
// (stored only as a hash), and returns the server id plus the plaintext agent
// token once. Token failures keep their fixed protocol error codes.
func (s *EnrollmentService) ConsumeToken(ctx context.Context, req EnrollRequest) (EnrollResponse, error) {
	token := strings.TrimSpace(req.Token)
	if token == "" {
		return EnrollResponse{}, &apperr.Error{
			Code:    protocol.ErrCodeEnrollTokenInvalid,
			Message: "enrollment token is invalid",
		}
	}
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		return EnrollResponse{}, validationErrorf("hostname is required")
	}
	version := strings.TrimSpace(req.Version)
	if version == "" {
		return EnrollResponse{}, validationErrorf("version is required")
	}
	if s == nil || s.store == nil {
		return EnrollResponse{}, internalError(errors.New("application: store is not configured"))
	}

	res, err := s.store.ConsumeEnrollmentToken(ctx, store.EnrollInput{
		Token:    token,
		Hostname: hostname,
		Version:  version,
		OS:       strings.TrimSpace(req.OS),
		Arch:     strings.TrimSpace(req.Arch),
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrEnrollTokenExpired):
			return EnrollResponse{}, &apperr.Error{
				Code:    protocol.ErrCodeEnrollTokenExpired,
				Message: "enrollment token has expired",
				Cause:   err,
			}
		case errors.Is(err, store.ErrEnrollTokenUsed):
			return EnrollResponse{}, &apperr.Error{
				Code:    protocol.ErrCodeEnrollTokenUsed,
				Message: "enrollment token has already been used",
				Cause:   err,
			}
		case errors.Is(err, store.ErrEnrollTokenInvalid), errors.Is(err, store.ErrEnrollTokenRevoked):
			return EnrollResponse{}, &apperr.Error{
				Code:    protocol.ErrCodeEnrollTokenInvalid,
				Message: "enrollment token is invalid",
				Cause:   err,
			}
		case protocol.IsValidationError(err):
			return EnrollResponse{}, validationError(err)
		default:
			return EnrollResponse{}, apperr.New(protocol.ErrCodeInternal, "enroll agent", err)
		}
	}
	return EnrollResponse{
		ServerID:   res.Server.ID,
		AgentToken: res.AgentToken,
	}, nil
}
