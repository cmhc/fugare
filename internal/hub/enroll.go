package hub

import (
	"context"

	"github.com/fugare/fugare/internal/application"
)

// Enroll consumes a one-time enrollment token, creates the server and its
// per-server 32-byte agent token (stored only as a hash), and returns the
// server id plus the plaintext agent token once.
func (h *Hub) Enroll(ctx context.Context, req application.EnrollRequest) (application.EnrollResponse, error) {
	return h.enrollment.ConsumeToken(ctx, req)
}
