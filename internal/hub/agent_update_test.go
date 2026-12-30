package hub_test

import (
	"errors"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/apperr"
	"github.com/fugare/fugare/internal/application"
	"github.com/fugare/fugare/internal/protocol"
)

func TestAgentUpdateRelay(t *testing.T) {
	e := newTestEnv(t, fastConfig())
	sid, tok := e.enrollAgent("agent-update")

	// Enrolled servers have not reported update capability yet.
	if _, err := e.agentUpdate.RequestAgentUpdate(e.ctx, application.AgentUpdateInput{ServerID: sid, Timeout: time.Second, Actor: "admin"}); !errors.Is(err, application.ErrAgentUpdateUnsupported) {
		t.Fatalf("unsupported RequestAgentUpdate error = %v, want ErrAgentUpdateUnsupported", err)
	}
	if _, err := e.agentUpdate.RequestAgentUpdate(e.ctx, application.AgentUpdateInput{ServerID: "missing-server", Timeout: time.Second, Actor: "admin"}); apperr.Code(err) != protocol.ErrCodeNotFound {
		t.Fatalf("missing server error = %v code=%q, want NOT_FOUND", err, apperr.Code(err))
	}

	c := e.connectSynced(tok, sid, "agent-update", 0)

	type outcome struct {
		res protocol.AgentUpdateResult
		err error
	}
	resultCh := make(chan outcome, 1)
	go func() {
		res, err := e.agentUpdate.RequestAgentUpdate(e.ctx, application.AgentUpdateInput{ServerID: sid, Timeout: 3 * time.Second, Actor: "admin"})
		resultCh <- outcome{res, err}
	}()

	reqEnv := c.readTyped(protocol.TypeAgentUpdate)
	req := decodePayload[protocol.AgentUpdateRequest](t, reqEnv)
	if err := req.Validate(); err != nil || req.RequestID == "" {
		t.Fatalf("agent_update request = %+v err=%v", req, err)
	}
	c.ack(reqEnv, true, "")
	resultPayload := protocol.AgentUpdateResult{
		RequestID: req.RequestID,
		Status:    protocol.AgentUpdateStatusUpdated,
		Message:   "updated aaaaaaaaaaaa -> bbbbbbbbbbbb",
	}
	c.send(protocol.TypeAgentUpdateResult, protocol.NewID(), "", resultPayload)

	select {
	case out := <-resultCh:
		if out.err != nil {
			t.Fatalf("RequestAgentUpdate online error: %v", out.err)
		}
		if out.res.RequestID != req.RequestID || out.res.Status != resultPayload.Status || out.res.Message != resultPayload.Message {
			t.Fatalf("agent update result = %+v, want %+v", out.res, resultPayload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for agent update result")
	}

	// No result times out with UPDATE_FAILED.
	timeoutCh := make(chan outcome, 1)
	go func() {
		res, err := e.agentUpdate.RequestAgentUpdate(e.ctx, application.AgentUpdateInput{ServerID: sid, Timeout: 200 * time.Millisecond, Actor: "admin"})
		timeoutCh <- outcome{res, err}
	}()
	reqEnv2 := c.readTyped(protocol.TypeAgentUpdate)
	c.ack(reqEnv2, true, "")
	select {
	case out := <-timeoutCh:
		if apperr.Code(out.err) != protocol.ErrCodeUpdateFailed {
			t.Fatalf("timeout error = %v code=%q, want UPDATE_FAILED", out.err, apperr.Code(out.err))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for agent update timeout")
	}

	// Disconnecting makes the next request fail as offline.
	c.close()
	waitFor(t, 2*time.Second, "agent offline after update", func() bool {
		return !e.getServer(sid).Online
	})
	if _, err := e.agentUpdate.RequestAgentUpdate(e.ctx, application.AgentUpdateInput{ServerID: sid, Timeout: 150 * time.Millisecond, Actor: "admin"}); !errors.Is(err, apperr.ErrAgentOffline) {
		t.Fatalf("offline RequestAgentUpdate error = %v, want ErrAgentOffline", err)
	}
}
