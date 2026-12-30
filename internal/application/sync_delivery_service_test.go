package application

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/protocol"
)

type fakeSyncSnapshotLoader struct {
	delivery   ServerSyncSnapshot
	err        error
	calls      int
	lastServer string
	lastNowMS  int64
}

func (l *fakeSyncSnapshotLoader) LoadSyncSnapshot(_ context.Context, serverID string, nowMS int64) (ServerSyncSnapshot, error) {
	l.calls++
	l.lastServer = serverID
	l.lastNowMS = nowMS
	return l.delivery, l.err
}

type fakeSyncDeliverySession struct {
	alreadySynced bool
	markCalls     int
	sends         []protocol.Envelope
	shutdownCalls int
	sendErrAt     int
	sendErr       error
}

func (s *fakeSyncDeliverySession) MarkSynced() bool {
	s.markCalls++
	return !s.alreadySynced
}

func (s *fakeSyncDeliverySession) SendReliable(env protocol.Envelope) error {
	if s.sendErr != nil && s.sendErrAt == len(s.sends) {
		return s.sendErr
	}
	s.sends = append(s.sends, env)
	return nil
}

func (s *fakeSyncDeliverySession) Shutdown() {
	s.shutdownCalls++
}

var _ SyncDeliverySession = (*fakeSyncDeliverySession)(nil)

func TestSyncDeliveryServiceDeliverOrder(t *testing.T) {
	now := int64(1_700_000_000_000)
	logSources := &protocol.LogSourcesConfig{
		Revision: 4,
		Sources:  []protocol.LogSource{{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log", Format: "auto"}},
	}
	loader := &fakeSyncSnapshotLoader{delivery: ServerSyncSnapshot{
		Snapshot: protocol.PolicySnapshot{Revision: 7, GeneratedAt: now},
		Bans: []protocol.Decision{
			{ID: "dec-a", IP: "203.0.113.10", Scope: protocol.ScopeGlobal, Action: protocol.ActionBan, Reason: "a"},
			{ID: "dec-b", IP: "203.0.113.11", Scope: protocol.ScopeLocal, ServerID: "srv-a", Action: protocol.ActionBan, Reason: "b"},
		},
		LogSources: logSources,
	}}
	coord := NewSyncCoordinator()
	svc := NewSyncDeliveryService(loader, coord, func() int64 { return now }, &recordingLogger{})
	session := &fakeSyncDeliverySession{}

	if err := svc.Deliver(context.Background(), session, "srv-a"); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if session.markCalls != 1 {
		t.Fatalf("MarkSynced calls = %d, want 1", session.markCalls)
	}
	if loader.calls != 1 || loader.lastServer != "srv-a" || loader.lastNowMS != now {
		t.Fatalf("loader calls=%d server=%q now=%d", loader.calls, loader.lastServer, loader.lastNowMS)
	}
	if session.shutdownCalls != 0 {
		t.Fatalf("Shutdown calls = %d, want 0", session.shutdownCalls)
	}
	if len(session.sends) != 4 {
		t.Fatalf("sends = %d, want snapshot + 2 bans + log_sources", len(session.sends))
	}
	wantTypes := []string{protocol.TypePolicySnapshot, protocol.TypeBan, protocol.TypeBan, protocol.TypeLogSources}
	for i, want := range wantTypes {
		if session.sends[i].Type != want {
			t.Fatalf("send[%d] type = %q, want %q", i, session.sends[i].Type, want)
		}
		if session.sends[i].ID == "" || session.sends[i].ServerID != "srv-a" {
			t.Fatalf("send[%d] envelope = %+v", i, session.sends[i])
		}
	}
	var snap protocol.PolicySnapshot
	if err := session.sends[0].DecodePayload(&snap); err != nil || snap.Revision != 7 {
		t.Fatalf("snapshot payload = %+v, err %v", snap, err)
	}
	for i, wantID := range []string{"dec-a", "dec-b"} {
		var ban protocol.Ban
		if err := session.sends[1+i].DecodePayload(&ban); err != nil || ban.DecisionID != wantID {
			t.Fatalf("ban[%d] payload = %+v, err %v", i, ban, err)
		}
	}
	var logCfg protocol.LogSourcesConfig
	if err := session.sends[3].DecodePayload(&logCfg); err != nil || logCfg.Revision != 4 {
		t.Fatalf("log sources payload = %+v, err %v", logCfg, err)
	}
}

func TestSyncDeliveryServiceAlreadySynced(t *testing.T) {
	loader := &fakeSyncSnapshotLoader{}
	svc := NewSyncDeliveryService(loader, NewSyncCoordinator(), nil, &recordingLogger{})
	session := &fakeSyncDeliverySession{alreadySynced: true}
	if err := svc.Deliver(context.Background(), session, "srv-a"); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if loader.calls != 0 || len(session.sends) != 0 || session.shutdownCalls != 0 {
		t.Fatalf("already synced delivery load=%d sends=%d shutdown=%d, want none", loader.calls, len(session.sends), session.shutdownCalls)
	}
}

func TestSyncDeliveryServiceFailClosedAndSendErrors(t *testing.T) {
	loadErr := errors.New("snapshot boom")
	loader := &fakeSyncSnapshotLoader{err: loadErr}
	svc := NewSyncDeliveryService(loader, NewSyncCoordinator(), nil, &recordingLogger{})
	session := &fakeSyncDeliverySession{}
	if err := svc.Deliver(context.Background(), session, "srv-a"); !errors.Is(err, loadErr) {
		t.Fatalf("Deliver error = %v, want %v", err, loadErr)
	}
	if session.shutdownCalls != 1 || len(session.sends) != 0 {
		t.Fatalf("snapshot failure shutdown=%d sends=%d, want shutdown once and no sends", session.shutdownCalls, len(session.sends))
	}

	loader = &fakeSyncSnapshotLoader{delivery: ServerSyncSnapshot{
		Snapshot: protocol.PolicySnapshot{Revision: 1, GeneratedAt: 1},
		Bans:     []protocol.Decision{{ID: "dec-a", Scope: protocol.ScopeGlobal}},
	}}
	sendErr := errors.New("enqueue failed")
	svc = NewSyncDeliveryService(loader, NewSyncCoordinator(), nil, &recordingLogger{})
	session = &fakeSyncDeliverySession{sendErr: sendErr, sendErrAt: 0}
	if err := svc.Deliver(context.Background(), session, "srv-a"); !errors.Is(err, sendErr) {
		t.Fatalf("Deliver send error = %v, want %v", err, sendErr)
	}
	if session.shutdownCalls != 0 || len(session.sends) != 0 {
		t.Fatalf("snapshot send failure shutdown=%d sends=%d, want no shutdown and no later sends", session.shutdownCalls, len(session.sends))
	}
}

func TestSyncDeliveryServiceHoldsSyncCoordinator(t *testing.T) {
	loader := &fakeSyncSnapshotLoader{delivery: ServerSyncSnapshot{
		Snapshot: protocol.PolicySnapshot{Revision: 1, GeneratedAt: 1},
	}}
	coord := NewSyncCoordinator()
	svc := NewSyncDeliveryService(loader, coord, func() int64 { return 1 }, &recordingLogger{})
	session := &fakeSyncDeliverySession{}
	coord.Lock()
	done := make(chan error, 1)
	go func() {
		done <- svc.Deliver(context.Background(), session, "srv-a")
	}()
	select {
	case err := <-done:
		coord.Unlock()
		t.Fatalf("Deliver finished while sync coordinator was held: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if session.markCalls != 0 || loader.calls != 0 {
		coord.Unlock()
		t.Fatalf("Deliver ran before acquiring coordinator: mark=%d load=%d", session.markCalls, loader.calls)
	}
	coord.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Deliver after unlock: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Deliver did not finish after coordinator unlock")
	}
	if len(session.sends) != 1 || session.sends[0].Type != protocol.TypePolicySnapshot {
		t.Fatalf("sends after unlock = %+v, want snapshot", session.sends)
	}
}
