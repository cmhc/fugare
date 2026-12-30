package application

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fugare/fugare/internal/outbox"
	"github.com/fugare/fugare/internal/store"
)

type blockingPolicyPublisher struct {
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newBlockingPolicyPublisher() *blockingPolicyPublisher {
	return &blockingPolicyPublisher{
		entered: make(chan struct{}, 4),
		release: make(chan struct{}),
	}
}

func (p *blockingPolicyPublisher) PublishPolicy(ctx context.Context) error {
	p.calls.Add(1)
	p.entered <- struct{}{}
	<-p.release
	return nil
}

func TestProbeOutboxImmediatePublishRace(t *testing.T) {
	st, _ := newApplicationTestStore(t)
	ctx := context.Background()
	pub := newBlockingPolicyPublisher()
	svc := NewRuleService(st, pub, &recordingLogger{})

	done := make(chan error, 1)
	go func() {
		_, err := svc.Create(ctx, validCreateRuleInput("rule-race-probe"))
		done <- err
	}()

	select {
	case <-pub.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("service did not start publishing")
	}

	dispatcher := outbox.NewDispatcher(st, pub, &fakeLogSourcePublisher{}, &recordingLogger{})
	drainDone := make(chan struct{})
	go func() {
		dispatcher.Drain(ctx)
		close(drainDone)
	}()

	time.Sleep(100 * time.Millisecond)
	select {
	case <-pub.entered:
		t.Errorf("dispatcher published the same outbox row while immediate publish was in flight")
	case <-time.After(200 * time.Millisecond):
	}
	close(pub.release)
	if err := <-done; err != nil {
		t.Fatalf("Create: %v", err)
	}
	select {
	case <-drainDone:
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not finish")
	}
	if got := pub.calls.Load(); got != 1 {
		t.Fatalf("publish calls = %d, want 1", got)
	}
}

func TestProbeOutboxDuplicatePolicyRowsCoalesced(t *testing.T) {
	st, _ := newApplicationTestStore(t)
	ctx := context.Background()
	if err := st.WithTx(ctx, func(tx *store.Tx) error {
		for i := 0; i < 3; i++ {
			if _, err := tx.EnqueueOutbox(ctx, store.OutboxKindPolicy, ""); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	pub := &fakePolicyPublisher{}
	outbox.NewDispatcher(st, pub, &fakeLogSourcePublisher{}, &recordingLogger{}).Drain(ctx)
	if pub.calls != 1 {
		t.Fatalf("publish calls = %d, want 1 for 3 pending policy entries", pub.calls)
	}
}
