package outbox

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/fugare/fugare/internal/protocol"
	"github.com/fugare/fugare/internal/store"
)

type fakePolicyPublisher struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (f *fakePolicyPublisher) PublishPolicy(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.err
}

func (f *fakePolicyPublisher) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

type fakeLogSourcePublisher struct {
	mu      sync.Mutex
	calls   []string
	failFor string
}

func (f *fakeLogSourcePublisher) PublishLogSources(_ context.Context, serverID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, serverID)
	if f.failFor == serverID {
		return errors.New("publish log sources failed")
	}
	return nil
}

func openOutboxTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "center.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func enqueueOutbox(t *testing.T, st *store.Store, kind, serverID string) int64 {
	t.Helper()
	var id int64
	err := st.WithTx(context.Background(), func(tx *store.Tx) error {
		var err error
		id, err = tx.EnqueueOutbox(context.Background(), kind, serverID)
		return err
	})
	if err != nil {
		t.Fatalf("EnqueueOutbox: %v", err)
	}
	return id
}

func pendingOutbox(t *testing.T, st *store.Store) []store.OutboxEntry {
	t.Helper()
	entries, err := st.ListOutbox(context.Background(), 100)
	if err != nil {
		t.Fatalf("ListOutbox: %v", err)
	}
	return entries
}

func TestPublishPolicyOnceDeliversAndAcknowledges(t *testing.T) {
	ctx := context.Background()
	st := openOutboxTestStore(t)
	id := enqueueOutbox(t, st, store.OutboxKindPolicy, "")
	publisher := &fakePolicyPublisher{}

	PublishPolicyOnce(ctx, st, id, publisher, nil, "test")
	if publisher.calls != 1 {
		t.Fatalf("publish calls = %d, want 1", publisher.calls)
	}
	if entries := pendingOutbox(t, st); len(entries) != 0 {
		t.Fatalf("pending outbox after delivery = %+v, want none", entries)
	}

	// Acknowledged rows are not delivered again.
	PublishPolicyOnce(ctx, st, id, publisher, nil, "test")
	if publisher.calls != 1 {
		t.Fatalf("publish calls after duplicate ack = %d, want 1", publisher.calls)
	}
}

func TestPublishPolicyOnceReleasesLeaseOnFailure(t *testing.T) {
	ctx := context.Background()
	st := openOutboxTestStore(t)
	id := enqueueOutbox(t, st, store.OutboxKindPolicy, "")
	publisher := &fakePolicyPublisher{err: errors.New("publish down")}

	PublishPolicyOnce(ctx, st, id, publisher, nil, "test")
	if publisher.calls != 1 {
		t.Fatalf("publish calls = %d, want 1", publisher.calls)
	}
	entries := pendingOutbox(t, st)
	if len(entries) != 1 || entries[0].ClaimedUntil != 0 {
		t.Fatalf("pending outbox after failure = %+v, want one unleased entry", entries)
	}

	publisher.setErr(nil)
	PublishPolicyOnce(ctx, st, id, publisher, nil, "test")
	if publisher.calls != 2 {
		t.Fatalf("publish calls after retry = %d, want 2", publisher.calls)
	}
	if entries := pendingOutbox(t, st); len(entries) != 0 {
		t.Fatalf("pending outbox after retry = %+v, want none", entries)
	}
}

func TestPublishPolicyOnceSkipsRowLeasedByAnotherPublisher(t *testing.T) {
	ctx := context.Background()
	st := openOutboxTestStore(t)
	id := enqueueOutbox(t, st, store.OutboxKindPolicy, "")
	now := protocol.NowMS()
	leaseUntil := now + ClaimLease.Milliseconds()
	claimed, err := st.ClaimOutbox(ctx, id, now, leaseUntil)
	if err != nil || !claimed {
		t.Fatalf("ClaimOutbox = (%t, %v), want (true, nil)", claimed, err)
	}

	publisher := &fakePolicyPublisher{}
	PublishPolicyOnce(ctx, st, id, publisher, nil, "test")
	if publisher.calls != 0 {
		t.Fatalf("publish calls while leased = %d, want 0", publisher.calls)
	}

	if err := st.ReleaseOutboxClaim(ctx, id, leaseUntil); err != nil {
		t.Fatalf("ReleaseOutboxClaim: %v", err)
	}
	PublishPolicyOnce(ctx, st, id, publisher, nil, "test")
	if publisher.calls != 1 {
		t.Fatalf("publish calls after lease released = %d, want 1", publisher.calls)
	}
	if entries := pendingOutbox(t, st); len(entries) != 0 {
		t.Fatalf("pending outbox after delivery = %+v, want none", entries)
	}
}

func TestPublishLogSourcesOnceDeliversToServer(t *testing.T) {
	ctx := context.Background()
	st := openOutboxTestStore(t)
	id := enqueueOutbox(t, st, store.OutboxKindLogSources, "srv-1")
	publisher := &fakeLogSourcePublisher{}

	PublishLogSourcesOnce(ctx, st, id, publisher, nil, "srv-1")
	if len(publisher.calls) != 1 || publisher.calls[0] != "srv-1" {
		t.Fatalf("log source publish calls = %v, want [srv-1]", publisher.calls)
	}
	if entries := pendingOutbox(t, st); len(entries) != 0 {
		t.Fatalf("pending outbox after delivery = %+v, want none", entries)
	}
}

func TestDispatcherDrainCoalescesDuplicateTasks(t *testing.T) {
	ctx := context.Background()
	st := openOutboxTestStore(t)
	enqueueOutbox(t, st, store.OutboxKindPolicy, "")
	enqueueOutbox(t, st, store.OutboxKindPolicy, "")
	enqueueOutbox(t, st, store.OutboxKindPolicy, "")
	enqueueOutbox(t, st, store.OutboxKindLogSources, "srv-1")
	enqueueOutbox(t, st, store.OutboxKindLogSources, "srv-1")
	enqueueOutbox(t, st, store.OutboxKindLogSources, "srv-2")

	policy := &fakePolicyPublisher{}
	logSources := &fakeLogSourcePublisher{}
	dispatcher := NewDispatcher(st, policy, logSources, nil)
	dispatcher.Drain(ctx)

	if policy.calls != 1 {
		t.Fatalf("policy publish calls = %d, want 1", policy.calls)
	}
	if len(logSources.calls) != 2 || logSources.calls[0] != "srv-1" || logSources.calls[1] != "srv-2" {
		t.Fatalf("log source publish calls = %v, want [srv-1 srv-2]", logSources.calls)
	}
	if entries := pendingOutbox(t, st); len(entries) != 0 {
		t.Fatalf("pending outbox after drain = %+v, want none", entries)
	}
}

func TestDispatcherDrainRetriesFailedGroup(t *testing.T) {
	ctx := context.Background()
	st := openOutboxTestStore(t)
	enqueueOutbox(t, st, store.OutboxKindPolicy, "")
	enqueueOutbox(t, st, store.OutboxKindLogSources, "srv-1")

	policy := &fakePolicyPublisher{err: errors.New("publish down")}
	logSources := &fakeLogSourcePublisher{failFor: "srv-1"}
	dispatcher := NewDispatcher(st, policy, logSources, nil)
	dispatcher.Drain(ctx)

	if policy.calls != 1 || len(logSources.calls) != 1 {
		t.Fatalf("first drain calls = policy:%d logs:%v, want 1 and [srv-1]", policy.calls, logSources.calls)
	}
	entries := pendingOutbox(t, st)
	if len(entries) != 2 {
		t.Fatalf("pending outbox after failed drain = %+v, want 2 entries", entries)
	}
	for _, entry := range entries {
		if entry.ClaimedUntil != 0 {
			t.Fatalf("pending outbox entry still leased after failure: %+v", entry)
		}
	}

	policy.setErr(nil)
	logSources.failFor = ""
	dispatcher.Drain(ctx)
	if policy.calls != 2 || len(logSources.calls) != 2 {
		t.Fatalf("second drain calls = policy:%d logs:%v, want 2 and 2 calls", policy.calls, logSources.calls)
	}
	if entries := pendingOutbox(t, st); len(entries) != 0 {
		t.Fatalf("pending outbox after retry = %+v, want none", entries)
	}
}

func TestDispatcherDrainKeepsEntryWhenPublisherMissing(t *testing.T) {
	ctx := context.Background()
	st := openOutboxTestStore(t)
	enqueueOutbox(t, st, store.OutboxKindPolicy, "")

	dispatcher := NewDispatcher(st, nil, nil, nil)
	dispatcher.Drain(ctx)
	entries := pendingOutbox(t, st)
	if len(entries) != 1 || entries[0].ClaimedUntil != 0 {
		t.Fatalf("pending outbox with missing publisher = %+v, want one unleased entry", entries)
	}
}
