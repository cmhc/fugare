package agent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/selfupdate"
)

func TestAgentUpdateRequestHandling(t *testing.T) {
	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)
	cases := []struct {
		name            string
		selfUpdate      func(context.Context, string) (selfupdate.Result, error)
		wantStatus      string
		wantMessagePart string
		wantRestart     bool
	}{
		{
			name: "updated",
			selfUpdate: func(context.Context, string) (selfupdate.Result, error) {
				return selfupdate.Result{Updated: true, LocalSHA256: hashA, RemoteSHA256: hashB}, nil
			},
			wantStatus:      protocol.AgentUpdateStatusUpdated,
			wantMessagePart: "updated aaaaaaaaaaaa -> bbbbbbbbbbbb",
			wantRestart:     true,
		},
		{
			name: "up to date",
			selfUpdate: func(context.Context, string) (selfupdate.Result, error) {
				return selfupdate.Result{UpToDate: true, LocalSHA256: hashA, RemoteSHA256: hashA}, nil
			},
			wantStatus:      protocol.AgentUpdateStatusUpToDate,
			wantMessagePart: "up to date",
			wantRestart:     false,
		},
		{
			name: "failed",
			selfUpdate: func(context.Context, string) (selfupdate.Result, error) {
				return selfupdate.Result{}, errors.New("download failed: HTTP 404")
			},
			wantStatus:      protocol.AgentUpdateStatusFailed,
			wantMessagePart: "download failed: HTTP 404",
			wantRestart:     false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCenter(t)
			var mu sync.Mutex
			updateCalls := 0
			restartCalls := 0
			var gotCenterURL string
			h := newTestHarness(t, c, func(cfg *Config) {
				cfg.AgentUpdateRestartDelay = time.Millisecond
				cfg.SelfUpdate = func(ctx context.Context, centerURL string) (selfupdate.Result, error) {
					mu.Lock()
					updateCalls++
					gotCenterURL = centerURL
					mu.Unlock()
					return tc.selfUpdate(ctx, centerURL)
				}
				cfg.RestartAgent = func() error {
					mu.Lock()
					restartCalls++
					mu.Unlock()
					return nil
				}
			})
			syncMsg := c.waitType(t, protocol.TypeSyncDone, waitTimeout)
			reqID := "req-" + tc.name
			env := c.sendToConn(t, syncMsg.ConnID, protocol.TypeAgentUpdate, protocol.AgentUpdateRequest{RequestID: reqID})
			if ack := c.waitAck(t, env.ID, true, waitTimeout); !ack.OK {
				t.Fatalf("agent_update ack = %+v", ack)
			}
			msg := c.waitType(t, protocol.TypeAgentUpdateResult, waitTimeout)
			var res protocol.AgentUpdateResult
			if err := msg.Env.DecodePayload(&res); err != nil {
				t.Fatalf("decode agent_update_result: %v", err)
			}
			if err := res.Validate(); err != nil {
				t.Fatalf("invalid agent_update_result: %v", err)
			}
			if res.RequestID != reqID || res.Status != tc.wantStatus || !strings.Contains(res.Message, tc.wantMessagePart) {
				t.Fatalf("agent_update_result = %+v, want status %q message containing %q", res, tc.wantStatus, tc.wantMessagePart)
			}
			waitCondition(t, waitTimeout, "self-update finished", func() bool {
				mu.Lock()
				defer mu.Unlock()
				if updateCalls != 1 {
					return false
				}
				if tc.wantRestart {
					return restartCalls == 1
				}
				return true
			})
			if !tc.wantRestart {
				time.Sleep(30 * time.Millisecond)
			}
			mu.Lock()
			defer mu.Unlock()
			if updateCalls != 1 {
				t.Fatalf("self-update calls = %d, want 1", updateCalls)
			}
			if gotCenterURL != c.srv.URL {
				t.Fatalf("self-update center URL = %q, want %q", gotCenterURL, c.srv.URL)
			}
			wantRestarts := 0
			if tc.wantRestart {
				wantRestarts = 1
			}
			if restartCalls != wantRestarts {
				t.Fatalf("restart calls = %d, want %d", restartCalls, wantRestarts)
			}
			if h.rt == nil {
				t.Fatal("runtime missing")
			}
		})
	}
}

func TestAgentUpdateRejectsInvalidRequest(t *testing.T) {
	c := newTestCenter(t)
	_ = newTestHarness(t, c)
	syncMsg := c.waitType(t, protocol.TypeSyncDone, waitTimeout)
	env := c.sendToConn(t, syncMsg.ConnID, protocol.TypeAgentUpdate, protocol.AgentUpdateRequest{})
	ack := c.waitAck(t, env.ID, false, waitTimeout)
	if ack.ErrorCode != protocol.ErrCodeValidationError {
		t.Fatalf("invalid agent_update ack error = %q, want %q", ack.ErrorCode, protocol.ErrCodeValidationError)
	}
}
