package concurrency

import (
	stdctx "context"
	stderrors "errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestBoundedPoolPanicIsolationAndQuota(t *testing.T) {
	pool := NewPool(PoolConfig{MaxWorkers: 4, MaxTasks: 2, QueueSize: 2})
	defer pool.Close()

	gate := make(chan struct{})
	h1, err := pool.Submit(stdctx.Background(), func(stdctx.Context) (any, error) {
		<-gate
		return 1, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	h2, err := pool.Submit(stdctx.Background(), func(stdctx.Context) (any, error) {
		panic("boom")
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h2.Await(stdctx.Background()); err == nil {
		t.Fatalf("expected panic to become isolated error")
	}

	h3, err := pool.Submit(stdctx.Background(), func(stdctx.Context) (any, error) {
		<-gate
		return 3, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Submit(stdctx.Background(), func(stdctx.Context) (any, error) { return 4, nil }); err == nil {
		t.Fatalf("expected MaxTasks limit error while 2 tasks active")
	}
	close(gate)
	v1, err := h1.Await(stdctx.Background())
	if err != nil || v1 != 1 {
		t.Fatalf("unexpected h1: val=%v err=%v", v1, err)
	}
	v3, err := h3.Await(stdctx.Background())
	if err != nil || v3 != 3 {
		t.Fatalf("unexpected h3: val=%v err=%v", v3, err)
	}
}

func TestTaskGroupSiblingCancellationAndStructuredJoin(t *testing.T) {
	pool := NewPool(PoolConfig{MaxWorkers: 8, MaxTasks: 8, QueueSize: 8})
	defer pool.Close()

	tg := NewTaskGroup(stdctx.Background(), pool, 8)
	var siblingExited atomic.Bool
	_, err := tg.Spawn(func(ctx stdctx.Context) (any, error) {
		<-ctx.Done()
		siblingExited.Store(true)
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = tg.Spawn(func(ctx stdctx.Context) (any, error) {
		time.Sleep(15 * time.Millisecond)
		return nil, stderrors.New("child failure")
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, wErr := tg.Wait(stdctx.Background()); wErr == nil {
		t.Fatalf("expected TaskGroup Wait to return child failure")
	}
	if !siblingExited.Load() {
		t.Fatalf("expected sibling task to observe cancellation and finish before Wait returned")
	}
}

func TestUnbufferedChannelRendezvousAndSelect(t *testing.T) {
	ch0, err := NewChannel(0, 16)
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := ch0.TrySend("immediate"); err != nil || sent {
		t.Fatalf("unbuffered channel TrySend must not succeed without receiver: sent=%v err=%v", sent, err)
	}

	recvDone := make(chan any, 1)
	go func() {
		v, ok, rErr := ch0.Recv(stdctx.Background())
		if rErr == nil && ok {
			recvDone <- v
		}
	}()
	if err := ch0.Send(stdctx.Background(), "hello"); err != nil {
		t.Fatalf("unbuffered Send failed: %v", err)
	}
	if got := <-recvDone; got != "hello" {
		t.Fatalf("expected rendezvous 'hello', got %v", got)
	}

	// Select across recv and timeout.
	chA, _ := NewChannel(1, 16)
	chB, _ := NewChannel(1, 16)
	_ = chB.Send(stdctx.Background(), 99)
	res, err := Select(stdctx.Background(),
		SelectCase{Kind: SelectRecv, Chan: chA},
		SelectCase{Kind: SelectRecv, Chan: chB},
		SelectCase{Kind: SelectAfter, After: 500 * time.Millisecond},
	)
	if err != nil || res.Index != 1 || res.Value != 99 || !res.Ok {
		t.Fatalf("unexpected select result: %+v err=%v", res, err)
	}

	// Timeout branch when channels remain empty.
	resTO, err := Select(stdctx.Background(),
		SelectCase{Kind: SelectRecv, Chan: chA},
		SelectCase{Kind: SelectAfter, After: 15 * time.Millisecond},
	)
	if err != nil || resTO.Index != 1 {
		t.Fatalf("expected after branch (index 1), got %+v err=%v", resTO, err)
	}

	// Idempotent close & ChannelClosed error.
	_ = chA.Close()
	_ = chA.Close()
	if err := chA.Send(stdctx.Background(), 1); !stderrors.Is(err, ErrChannelClosed) {
		t.Fatalf("expected ErrChannelClosed, got %v", err)
	}
}

func TestMutexAndRwLockConcurrency(t *testing.T) {
	mx := NewMutex(0)
	rw := NewRwLock("init")

	v, err := mx.Lock(stdctx.Background())
	if err != nil || v != 0 {
		t.Fatalf("mutex lock failed: %v %v", v, err)
	}
	mx.Set(42)
	mx.Unlock()
	if mx.Get() != 42 {
		t.Fatalf("expected mutex value 42, got %v", mx.Get())
	}

	// Two concurrent readers succeed simultaneously.
	r1, err1 := rw.RLock(stdctx.Background())
	r2, err2 := rw.RLock(stdctx.Background())
	if err1 != nil || err2 != nil || r1 != "init" || r2 != "init" {
		t.Fatalf("concurrent RLock failed: (%v,%v) (%v,%v)", r1, err1, r2, err2)
	}
	rw.RUnlock()
	rw.RUnlock()

	if _, err := rw.Lock(stdctx.Background()); err != nil {
		t.Fatal(err)
	}
	rw.Set("updated")
	rw.Unlock()
	if rw.Get() != "updated" {
		t.Fatalf("expected rw value 'updated', got %v", rw.Get())
	}
}
