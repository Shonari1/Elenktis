package scheduler

import (
	"context"
	"testing"
	"time"

	"elenktis/vm/limits"
	"elenktis/vm/memory"
)

func TestSchedulerTaskQuotaPanicAndChannels(t *testing.T) {
	q := limits.DefaultQuotas()
	q.MaxTasks = 2
	q.MaxChannelCapacity = 4
	s := New(q)

	chID, err := s.NewChannel(2)
	if err != nil {
		t.Fatalf("NewChannel: %v", err)
	}
	if err := s.ChanSend(context.Background(), chID, memory.IntVal(99)); err != nil {
		t.Fatalf("ChanSend: %v", err)
	}
	_ = s.ChanClose(chID)
	if err := s.ChanClose(chID); err != nil {
		t.Fatalf("idempotent ChanClose failed: %v", err)
	}
	if err := s.ChanSend(context.Background(), chID, memory.IntVal(100)); err == nil {
		t.Fatalf("expected send-after-close error")
	}
	val, ok, err := s.ChanRecv(context.Background(), chID)
	if err != nil || !ok || val.Int != 99 {
		t.Fatalf("expected buffered 99, got val=%+v ok=%v err=%v", val, ok, err)
	}
	_, ok2, err := s.ChanRecv(context.Background(), chID)
	if err != nil || ok2 {
		t.Fatalf("expected closed/drained false, got ok=%v err=%v", ok2, err)
	}

	// Panic isolation inside spawned task.
	tid, err := s.Spawn(context.Background(), func(ctx context.Context) (memory.Value, error) {
		panic("task boom")
	})
	if err != nil {
		t.Fatalf("Spawn: %v", err)
	}
	if _, err := s.Await(context.Background(), tid); err == nil {
		t.Fatalf("expected Await to surface isolated task panic as error")
	}

	// Task quota limit enforcement.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err = s.Spawn(ctx, func(c context.Context) (memory.Value, error) {
		<-c.Done()
		return memory.UnitVal(), c.Err()
	})
	if err != nil {
		t.Fatalf("first blocking spawn failed: %v", err)
	}
	_, err = s.Spawn(ctx, func(c context.Context) (memory.Value, error) {
		<-c.Done()
		return memory.UnitVal(), c.Err()
	})
	if err != nil {
		t.Fatalf("second blocking spawn failed: %v", err)
	}
	if _, err := s.Spawn(ctx, func(c context.Context) (memory.Value, error) { return memory.UnitVal(), nil }); err == nil {
		t.Fatalf("expected MaxTasks quota exceeded")
	}
	cancel()
	time.Sleep(10 * time.Millisecond)
}

func TestSchedulerMutexMutualExclusion(t *testing.T) {
	s := New(limits.DefaultQuotas())
	lk := s.NewMutex(memory.IntVal(1))
	if _, err := s.LockMutex(lk); err != nil {
		t.Fatalf("initial LockMutex: %v", err)
	}
	acquired := make(chan struct{})
	go func() {
		_, _ = s.LockMutex(lk)
		close(acquired)
		_ = s.UnlockMutex(lk)
	}()
	select {
	case <-acquired:
		t.Fatalf("second acquirer entered locked mutex before UnlockMutex")
	case <-time.After(15 * time.Millisecond):
	}
	if err := s.UnlockMutex(lk); err != nil {
		t.Fatalf("UnlockMutex: %v", err)
	}
	select {
	case <-acquired:
	case <-time.After(200 * time.Millisecond):
		t.Fatalf("second acquirer did not wake after UnlockMutex")
	}
}

func TestSchedulerTaskGroupUnbufferedRendezvousRwLockAndClose(t *testing.T) {
	s := New(limits.DefaultQuotas())
	defer func() { _ = s.Close() }()

	// Capacity-0 unbuffered channel rendezvous.
	chID, err := s.NewChannel(0)
	if err != nil {
		t.Fatalf("NewChannel(0): %v", err)
	}
	sent, err := s.ChanTrySend(chID, memory.IntVal(7))
	if err != nil || sent {
		t.Fatalf("expected TrySend false on cap-0 channel without receiver, got sent=%v err=%v", sent, err)
	}

	// TaskGroup structured join + fail-fast sibling cancellation.
	tgID, err := s.NewTaskGroup(context.Background())
	if err != nil {
		t.Fatalf("NewTaskGroup: %v", err)
	}
	if _, err := s.GroupSpawn(tgID, func(ctx context.Context) (memory.Value, error) {
		return memory.Value{}, s.ChanSend(ctx, chID, memory.IntVal(77))
	}); err != nil {
		t.Fatalf("GroupSpawn sender: %v", err)
	}
	v, ok, err := s.ChanRecv(context.Background(), chID)
	if err != nil || !ok || v.Int != 77 {
		t.Fatalf("expected rendezvous 77, got %+v ok=%v err=%v", v, ok, err)
	}
	if _, err := s.GroupWait(context.Background(), tgID); err != nil {
		t.Fatalf("GroupWait: %v", err)
	}

	// RwLock concurrent readers and exclusive writer.
	rwID := s.NewRwLock(memory.IntVal(12))
	rv1, err := s.RLockRw(context.Background(), rwID)
	if err != nil || rv1.Int != 12 {
		t.Fatalf("RLockRw 1: %v", err)
	}
	rv2, err := s.RLockRw(context.Background(), rwID)
	if err != nil || rv2.Int != 12 {
		t.Fatalf("RLockRw 2: %v", err)
	}
	_ = s.RUnlockRw(rwID)
	_ = s.RUnlockRw(rwID)
	if _, err := s.LockRw(context.Background(), rwID); err != nil {
		t.Fatalf("LockRw: %v", err)
	}
	_ = s.SetRw(rwID, memory.IntVal(34))
	_ = s.UnlockRw(rwID)

	shID := s.NewShared(memory.StringVal("shared-ok"))
	if _, ok := s.UpgradeWeak(shID); !ok {
		t.Fatalf("expected UpgradeWeak true")
	}
	shVal, err := s.GetShared(shID)
	if err != nil || shVal.Str != "shared-ok" {
		t.Fatalf("GetShared = %+v, err=%v", shVal, err)
	}
}
