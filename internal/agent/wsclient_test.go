package agent

import (
	"context"
	"io"
	"log"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/agent/state"
	"github.com/fugare/fugare/internal/enforcer"
	"github.com/fugare/fugare/internal/engine"
	"github.com/fugare/fugare/internal/protocol"
)

// newBareTestRuntime creates a Runtime without starting Run so tests can drive
// wsClient.runSession and processIngestQueue directly.
func newBareTestRuntime(t *testing.T, center *testCenter, opts ...func(*Config)) *Runtime {
	t.Helper()
	dir := t.TempDir()
	st, err := state.Open(filepath.Join(dir, "agent.db"))
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	clock := newTestClock(testBaseMS)
	enf := enforcer.NewMemory(enforcer.WithClock(clock.Now))
	cfg := Config{
		ServerID:          testServerID,
		Token:             testAgentTok,
		Hostname:          "host-1",
		Version:           "test-1.0",
		OS:                "linux",
		Arch:              "amd64",
		State:             st,
		Enforcer:          enf,
		NetInfo:           engine.StaticNetInfo{},
		Clock:             clock,
		NewID:             newSeqIDs("id").next,
		SweepInterval:     5 * time.Millisecond,
		ReportInterval:    time.Hour,
		HeartbeatInterval: time.Hour,
		ReconnectMin:      10 * time.Millisecond,
		ReconnectMax:      80 * time.Millisecond,
		EventRetryMin:     10 * time.Millisecond,
		EventRetryMax:     80 * time.Millisecond,
		AckTimeout:        2 * time.Second,
		Logger:            log.New(io.Discard, "", 0),
	}
	if center != nil {
		cfg.CenterURL = center.srv.URL
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	rt, err := New(context.Background(), cfg)
	if err != nil {
		_ = st.Close()
		_ = enf.Close()
		t.Fatalf("create runtime: %v", err)
	}
	t.Cleanup(func() {
		_ = rt.store.Close()
		_ = rt.enforcer.Close()
	})
	return rt
}

// blockingBanEnforcer blocks Ban until release is closed, keeping a session's
// readLoop busy inside handleBan/handleMessage.
type blockingBanEnforcer struct {
	*enforcer.Memory
	entered chan struct{}
	once    sync.Once
	release chan struct{}
}

func newBlockingBanEnforcer() *blockingBanEnforcer {
	return &blockingBanEnforcer{
		Memory:  enforcer.NewMemory(),
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (e *blockingBanEnforcer) Ban(ctx context.Context, ip string, timeout time.Duration) error {
	e.once.Do(func() { close(e.entered) })
	<-e.release
	return e.Memory.Ban(ctx, ip, timeout)
}

type sessionResult struct {
	established bool
	err         error
}

func TestSessionWaitsReadLoop(t *testing.T) {
	t.Run("contextCancelWhileReadLoopHandlesMessage", func(t *testing.T) {
		center := newTestCenter(t)
		enf := newBlockingBanEnforcer()
		rt := newBareTestRuntime(t, center, func(cfg *Config) {
			cfg.Enforcer = enf
		})

		var exitMu sync.Mutex
		var events []string
		record := func(name string) {
			exitMu.Lock()
			events = append(events, name)
			exitMu.Unlock()
		}
		rt.ws.onReadLoopExit = func() { record("readLoopExit") }

		wsURL, err := WebSocketURL(center.srv.URL)
		if err != nil {
			t.Fatalf("WebSocketURL: %v", err)
		}
		conn, err := rt.ws.dial(context.Background(), wsURL)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		results := make(chan sessionResult, 1)
		go func() {
			established, err := rt.ws.runSession(ctx, conn)
			record("sessionReturned")
			results <- sessionResult{established: established, err: err}
		}()

		syncMsg := center.waitType(t, protocol.TypeSyncDone, waitTimeout)
		center.sendToConn(t, syncMsg.ConnID, protocol.TypeBan, protocol.Ban{
			DecisionID:      "block-readloop",
			IP:              "198.51.100.10",
			Scope:           protocol.ScopeGlobal,
			Reason:          "test",
			DurationSeconds: 60,
			ExpiresAt:       testBaseMS + 60_000,
		})
		select {
		case <-enf.entered:
		case <-time.After(waitTimeout):
			t.Fatal("readLoop did not enter handleBan")
		}

		cancel()
		select {
		case res := <-results:
			t.Fatalf("runSession returned while readLoop was still in handleBan: %+v", res)
		case <-time.After(100 * time.Millisecond):
		}

		exitMu.Lock()
		gotEvents := append([]string(nil), events...)
		exitMu.Unlock()
		if len(gotEvents) != 0 {
			t.Fatalf("hooks recorded before readLoop exited: %v", gotEvents)
		}

		close(enf.release)
		select {
		case <-results:
		case <-time.After(waitTimeout):
			t.Fatal("runSession did not return after readLoop unblocked")
		}

		exitMu.Lock()
		gotEvents = append([]string(nil), events...)
		exitMu.Unlock()
		if len(gotEvents) < 2 || gotEvents[0] != "readLoopExit" || gotEvents[1] != "sessionReturned" {
			t.Fatalf("readLoop exit ordering = %v, want readLoopExit before sessionReturned", gotEvents)
		}
	})

	t.Run("contextCancelWhileReadLoopBlockedOnRead", func(t *testing.T) {
		center := newTestCenter(t)
		rt := newBareTestRuntime(t, center)
		var exited atomic.Bool
		rt.ws.onReadLoopExit = func() {
			time.Sleep(20 * time.Millisecond)
			exited.Store(true)
		}

		wsURL, err := WebSocketURL(center.srv.URL)
		if err != nil {
			t.Fatalf("WebSocketURL: %v", err)
		}
		conn, err := rt.ws.dial(context.Background(), wsURL)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		results := make(chan sessionResult, 1)
		go func() {
			established, err := rt.ws.runSession(ctx, conn)
			results <- sessionResult{established: established, err: err}
		}()
		center.waitType(t, protocol.TypeSyncDone, waitTimeout)
		cancel()
		select {
		case <-results:
		case <-time.After(waitTimeout):
			t.Fatal("runSession did not return after context cancel")
		}
		if !exited.Load() {
			t.Fatal("runSession returned before readLoop exited")
		}
	})

	t.Run("normalServerClose", func(t *testing.T) {
		center := newTestCenter(t)
		rt := newBareTestRuntime(t, center)
		var exited atomic.Bool
		rt.ws.onReadLoopExit = func() {
			time.Sleep(20 * time.Millisecond)
			exited.Store(true)
		}

		wsURL, err := WebSocketURL(center.srv.URL)
		if err != nil {
			t.Fatalf("WebSocketURL: %v", err)
		}
		conn, err := rt.ws.dial(context.Background(), wsURL)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}

		results := make(chan sessionResult, 1)
		go func() {
			established, err := rt.ws.runSession(context.Background(), conn)
			results <- sessionResult{established: established, err: err}
		}()
		center.waitType(t, protocol.TypeSyncDone, waitTimeout)
		center.setOffline(true)
		select {
		case res := <-results:
			if res.err == nil {
				t.Fatal("runSession error = nil after server close")
			}
		case <-time.After(waitTimeout):
			t.Fatal("runSession did not return after server close")
		}
		if !exited.Load() {
			t.Fatal("runSession returned before readLoop exited")
		}
	})

	t.Run("sendHelloFailureBeforeReportLoop", func(t *testing.T) {
		center := newTestCenter(t)
		rt := newBareTestRuntime(t, center)
		var exited atomic.Bool
		rt.ws.onReadLoopExit = func() {
			time.Sleep(20 * time.Millisecond)
			exited.Store(true)
		}

		wsURL, err := WebSocketURL(center.srv.URL)
		if err != nil {
			t.Fatalf("WebSocketURL: %v", err)
		}
		conn, err := rt.ws.dial(context.Background(), wsURL)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		if err := conn.Close(); err != nil {
			t.Fatalf("close conn: %v", err)
		}

		results := make(chan sessionResult, 1)
		go func() {
			established, err := rt.ws.runSession(context.Background(), conn)
			results <- sessionResult{established: established, err: err}
		}()
		select {
		case res := <-results:
			if res.err == nil {
				t.Fatal("runSession error = nil, want sendHello failure")
			}
			if res.established {
				t.Fatal("runSession established = true, want false")
			}
		case <-time.After(waitTimeout):
			t.Fatal("runSession blocked on sendHello failure before reportLoop started")
		}
		if !exited.Load() {
			t.Fatal("runSession returned before readLoop exited on sendHello failure")
		}
	})

	t.Run("sendReportStateFailureBeforeReportLoop", func(t *testing.T) {
		center := newTestCenter(t)
		rt := newBareTestRuntime(t, center)
		var exited atomic.Bool
		rt.ws.onReadLoopExit = func() {
			time.Sleep(20 * time.Millisecond)
			exited.Store(true)
		}

		wsURL, err := WebSocketURL(center.srv.URL)
		if err != nil {
			t.Fatalf("WebSocketURL: %v", err)
		}
		conn, err := rt.ws.dial(context.Background(), wsURL)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		if err := rt.store.Close(); err != nil {
			t.Fatalf("close store: %v", err)
		}

		results := make(chan sessionResult, 1)
		go func() {
			established, err := rt.ws.runSession(context.Background(), conn)
			results <- sessionResult{established: established, err: err}
		}()
		select {
		case res := <-results:
			if res.err == nil {
				t.Fatal("runSession error = nil, want sendReportState failure")
			}
			if res.established {
				t.Fatal("runSession established = true, want false")
			}
		case <-time.After(waitTimeout):
			t.Fatal("runSession blocked on sendReportState failure before reportLoop started")
		}
		if !exited.Load() {
			t.Fatal("runSession returned before readLoop exited on sendReportState failure")
		}
	})
}
