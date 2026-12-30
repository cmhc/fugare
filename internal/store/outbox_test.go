package store

import (
	"context"
	"testing"
)

func TestOutboxClaimLeasePreventsConcurrentDelivery(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	var id int64
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		id, err = tx.EnqueueOutbox(ctx, OutboxKindPolicy, "")
		return err
	}); err != nil {
		t.Fatalf("EnqueueOutbox: %v", err)
	}

	now := int64(1_000)
	lease := now + 60_000
	claimed, err := st.ClaimOutbox(ctx, id, now, lease)
	if err != nil || !claimed {
		t.Fatalf("first ClaimOutbox = (%t, %v), want (true, nil)", claimed, err)
	}
	claimed, err = st.ClaimOutbox(ctx, id, now+1, lease+60_000)
	if err != nil || claimed {
		t.Fatalf("second ClaimOutbox = (%t, %v), want (false, nil)", claimed, err)
	}
	entries, err := st.ListClaimableOutbox(ctx, now+1, 10)
	if err != nil {
		t.Fatalf("ListClaimableOutbox: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("claimed entry still claimable: %+v", entries)
	}

	// A stale worker must not release or acknowledge another lease.
	if err := st.ReleaseOutboxClaim(ctx, id, lease+1); err != nil {
		t.Fatalf("ReleaseOutboxClaim with wrong lease: %v", err)
	}
	if err := st.DeleteOutboxClaimed(ctx, id, lease+1); err != nil {
		t.Fatalf("DeleteOutboxClaimed with wrong lease: %v", err)
	}
	entries, err = st.ListOutbox(ctx, 10)
	if err != nil || len(entries) != 1 {
		t.Fatalf("outbox after wrong-lease ack = %+v, err=%v", entries, err)
	}

	if err := st.ReleaseOutboxClaim(ctx, id, lease); err != nil {
		t.Fatalf("ReleaseOutboxClaim: %v", err)
	}
	claimed, err = st.ClaimOutbox(ctx, id, now+2, lease+120_000)
	if err != nil || !claimed {
		t.Fatalf("ClaimOutbox after release = (%t, %v), want (true, nil)", claimed, err)
	}
	if err := st.DeleteOutboxClaimed(ctx, id, lease); err != nil {
		t.Fatalf("DeleteOutboxClaimed with old lease: %v", err)
	}
	if entries, _ := st.ListOutbox(ctx, 10); len(entries) != 1 {
		t.Fatalf("old lease deleted a newly claimed row: %+v", entries)
	}
	if err := st.DeleteOutboxClaimed(ctx, id, lease+120_000); err != nil {
		t.Fatalf("DeleteOutboxClaimed: %v", err)
	}
	if entries, _ := st.ListOutbox(ctx, 10); len(entries) != 0 {
		t.Fatalf("outbox after ack = %+v, want none", entries)
	}
}

func TestOutboxExpiredLeaseIsClaimableAgain(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	var id int64
	if err := st.WithTx(ctx, func(tx *Tx) error {
		var err error
		id, err = tx.EnqueueOutbox(ctx, OutboxKindLogSources, "srv-1")
		return err
	}); err != nil {
		t.Fatalf("EnqueueOutbox: %v", err)
	}
	if claimed, err := st.ClaimOutbox(ctx, id, 1000, 2000); err != nil || !claimed {
		t.Fatalf("ClaimOutbox = (%t, %v)", claimed, err)
	}
	entries, err := st.ListClaimableOutbox(ctx, 2000, 10)
	if err != nil || len(entries) != 1 || entries[0].ID != id {
		t.Fatalf("expired lease entries = %+v, err=%v", entries, err)
	}
	claimed, err := st.ClaimOutbox(ctx, id, 2000, 3000)
	if err != nil || !claimed {
		t.Fatalf("claim after expiry = (%t, %v), want (true, nil)", claimed, err)
	}
}
