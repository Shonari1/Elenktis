package admission

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestAdmissionBoundsConcurrencyAndQueue(t *testing.T) {
	ctrl := New(1, 1)

	rel1, err := ctrl.Acquire(context.Background())
	if err != nil {
		t.Fatalf("first acquire failed: %v", err)
	}

	// Second caller waits in queue(1).
	done2 := make(chan error, 1)
	var rel2 func()
	go func() {
		r, aErr := ctrl.Acquire(context.Background())
		rel2 = r
		done2 <- aErr
	}()

	// Wait briefly until queued==1.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		_, q := ctrl.Stats()
		if q == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Third caller exceeds queue capacity -> immediate 503.
	if _, err := ctrl.Acquire(context.Background()); err == nil || !strings.Contains(err.Error(), "ELEN_PROXY_UNAVAILABLE") {
		t.Fatalf("expected ELEN_PROXY_UNAVAILABLE when queue full, got %v", err)
	}

	rel1()
	if err := <-done2; err != nil {
		t.Fatalf("queued caller failed after slot release: %v", err)
	}
	rel2()
	if a, q := ctrl.Stats(); a != 0 || q != 0 {
		t.Fatalf("expected 0 active/queued after release, got active=%d queued=%d", a, q)
	}
}
