package application

import (
	"context"
	"errors"
	"testing"

	"github.com/fugare/fugare/internal/outbox"
	"github.com/fugare/fugare/internal/store"
)

func TestOutboxDispatcherDrainsAndRetriesPendingEntries(t *testing.T) {
	ctx := context.Background()
	st, _ := newApplicationTestStore(t)
	if err := st.WithTx(ctx, func(tx *store.Tx) error {
		if _, err := tx.EnqueueOutbox(ctx, store.OutboxKindPolicy, ""); err != nil {
			return err
		}
		_, err := tx.EnqueueOutbox(ctx, store.OutboxKindLogSources, "srv-1")
		return err
	}); err != nil {
		t.Fatalf("enqueue outbox: %v", err)
	}

	policy := &fakePolicyPublisher{err: errors.New("publish down")}
	logSources := &fakeLogSourcePublisher{}
	dispatcher := outbox.NewDispatcher(st, policy, logSources, &recordingLogger{})
	dispatcher.Drain(ctx)

	if policy.calls != 1 {
		t.Fatalf("policy publish calls = %d, want 1", policy.calls)
	}
	if got := logSources.calls(); len(got) != 1 || got[0] != "srv-1" {
		t.Fatalf("log source publish calls = %v, want [srv-1]", got)
	}
	entries, err := st.ListOutbox(ctx, 10)
	if err != nil {
		t.Fatalf("ListOutbox: %v", err)
	}
	if len(entries) != 1 || entries[0].Kind != store.OutboxKindPolicy {
		t.Fatalf("pending outbox after failed policy publish = %+v, want one policy entry", entries)
	}

	// The next tick retries the failed entry and removes it after success.
	policy.err = nil
	dispatcher.Drain(ctx)
	if policy.calls != 2 {
		t.Fatalf("policy publish calls after retry = %d, want 2", policy.calls)
	}
	entries, err = st.ListOutbox(ctx, 10)
	if err != nil {
		t.Fatalf("ListOutbox after retry: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("pending outbox after retry = %+v, want none", entries)
	}
}
