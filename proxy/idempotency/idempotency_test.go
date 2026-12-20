package idempotency

import (
	"context"
	"testing"
	"time"
)

func TestMemoryStoreLifecycle(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore(16, nil)
	fp := Fingerprint("POST", "/v1/orders", []byte(`{"amount":10}`))

	existing, created, err := store.Reserve(ctx, "k1", fp, time.Minute)
	if err != nil || !created || existing != nil {
		t.Fatalf("expected initial reservation, got created=%v err=%v", created, err)
	}

	// Duplicate in-flight should return conflict (409).
	existing, created, err = store.Reserve(ctx, "k1", fp, time.Minute)
	if err != nil || created {
		t.Fatalf("expected existing reservation")
	}
	if _, err := CheckReservation(existing, fp); err == nil {
		t.Fatalf("expected in-flight conflict error")
	}

	// Different payload should fail with 422.
	if _, err := CheckReservation(existing, Fingerprint("POST", "/v1/orders", []byte(`{"amount":99}`))); err == nil {
		t.Fatalf("expected payload mismatch error")
	}

	// Once completed, matching fingerprint replays cleanly.
	if err := store.Complete(ctx, "k1", Record{Fingerprint: fp, StatusCode: 201, Body: []byte(`{"ok":true}`)}, time.Minute); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	existing, _, _ = store.Reserve(ctx, "k1", fp, time.Minute)
	replay, err := CheckReservation(existing, fp)
	if err != nil || !replay || existing.StatusCode != 201 {
		t.Fatalf("expected replay 201, got replay=%v err=%v status=%d", replay, err, existing.StatusCode)
	}
}
