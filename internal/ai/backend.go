package ai

import (
	"context"
	"time"

	"github.com/fugare/fugare/internal/protocol"
)

// DryrunRelay delegates an online dryrun to an agent. *hub.Hub implements it
// through RequestDryrun.
type DryrunRelay interface {
	RequestDryrun(ctx context.Context, serverID, draftID string, rule protocol.Rule, timeout time.Duration) (protocol.DryrunResult, error)
}
