package agent

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/selfupdate"
)

func (r *Runtime) runAgentSelfUpdate(ctx context.Context) (selfupdate.Result, error) {
	if r.cfg.SelfUpdate != nil {
		return r.cfg.SelfUpdate(ctx, r.cfg.CenterURL)
	}
	return selfupdate.Run(ctx, selfupdate.Options{CenterURL: r.cfg.CenterURL})
}

func (r *Runtime) restartAgentService() error {
	if r.cfg.RestartAgent != nil {
		return r.cfg.RestartAgent()
	}
	return selfupdate.RestartService()
}

// startAgentUpdate runs a center-requested self-update asynchronously, reports
// the result over the active WebSocket session, and restarts the service after
// a successful replacement.
func (r *Runtime) startAgentUpdate(requestID string) {
	r.agentUpdateMu.Lock()
	if r.agentUpdating {
		r.agentUpdateMu.Unlock()
		go r.reportAgentUpdateResult(protocol.AgentUpdateResult{
			RequestID: requestID,
			Status:    protocol.AgentUpdateStatusFailed,
			Message:   "an agent update is already in progress",
		})
		return
	}
	r.agentUpdating = true
	r.agentUpdateMu.Unlock()

	go func() {
		defer func() {
			r.agentUpdateMu.Lock()
			r.agentUpdating = false
			r.agentUpdateMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), DefaultAgentUpdateTimeout)
		defer cancel()
		res, err := r.runAgentSelfUpdate(ctx)
		result := agentUpdateResultFor(requestID, res, err)
		r.reportAgentUpdateResult(result)
		if err == nil && res.Updated {
			delay := r.cfg.AgentUpdateRestartDelay
			if delay > 0 {
				timer := time.NewTimer(delay)
				<-timer.C
			}
			if restartErr := r.restartAgentService(); restartErr != nil {
				r.logf("restart agent after update: %v", restartErr)
			}
		}
	}()
}

func (r *Runtime) reportAgentUpdateResult(result protocol.AgentUpdateResult) {
	if err := r.ws.sendAgentUpdateResult(result); err != nil {
		r.logf("send agent update result for %q: %v", result.RequestID, err)
	}
}

func agentUpdateResultFor(requestID string, res selfupdate.Result, err error) protocol.AgentUpdateResult {
	if err != nil {
		return protocol.AgentUpdateResult{
			RequestID: requestID,
			Status:    protocol.AgentUpdateStatusFailed,
			Message:   sanitizeAgentUpdateMessage(err.Error()),
		}
	}
	if res.Updated {
		return protocol.AgentUpdateResult{
			RequestID: requestID,
			Status:    protocol.AgentUpdateStatusUpdated,
			Message:   sanitizeAgentUpdateMessage(fmt.Sprintf("updated %s -> %s", shortSHA(res.LocalSHA256), shortSHA(res.RemoteSHA256))),
		}
	}
	return protocol.AgentUpdateResult{
		RequestID: requestID,
		Status:    protocol.AgentUpdateStatusUpToDate,
		Message:   "agent is already up to date",
	}
}

func shortSHA(sum string) string {
	if len(sum) > 12 {
		return sum[:12]
	}
	return sum
}

func sanitizeAgentUpdateMessage(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > protocol.MaxAgentUpdateMessageBytes {
		b := []byte(s)[:protocol.MaxAgentUpdateMessageBytes]
		for len(b) > 0 && !utf8.Valid(b) {
			b = b[:len(b)-1]
		}
		s = string(b)
	}
	return s
}
