package memory

import (
	"testing"

	"elenktis/vm/limits"
)

func TestValuesEqualityAndFormat(t *testing.T) {
	a := ListVal([]Value{IntVal(1), StringVal("hi")})
	b := ListVal([]Value{IntVal(1), StringVal("hi")})
	c := ListVal([]Value{IntVal(1), StringVal("bye")})
	if !Equal(a, b) || Equal(a, c) {
		t.Fatalf("unexpected ListVal structural equality results")
	}
	if !Equal(SomeVal(IntVal(7)), SomeVal(IntVal(7))) || Equal(SomeVal(IntVal(7)), NoneVal()) {
		t.Fatalf("unexpected Option equality")
	}
	if !Equal(OkVal(BoolVal(true)), OkVal(BoolVal(true))) || Equal(OkVal(BoolVal(true)), ErrVal(ErrorVal("E", "msg"))) {
		t.Fatalf("unexpected Result equality")
	}
	if got := Format(ErrorVal("E_CODE", "bad input")); got != "Error(E_CODE: bad input)" {
		t.Fatalf("unexpected Error format: %q", got)
	}
	if EstimateValueBytes(StringVal("abcd")) != 36 {
		t.Fatalf("unexpected String byte estimate: %d", EstimateValueBytes(StringVal("abcd")))
	}
}

func TestHeapAndArenaQuotas(t *testing.T) {
	q := limits.DefaultQuotas()
	q.MaxHeapObjects = 3
	q.MaxHeapBytes = 256
	q.MaxArenaBytes = 128
	q.MaxOpenArenas = 1

	tr := NewTracker(q)
	if _, err := tr.EnterArena(0); err != nil {
		t.Fatalf("EnterArena(0): %v", err)
	}
	if tr.ActiveArenas() != 1 {
		t.Fatalf("expected 1 active arena, got %d", tr.ActiveArenas())
	}
	if _, err := tr.EnterArena(1); err == nil {
		t.Fatalf("expected open arena limit error")
	}
	if err := tr.TrackAlloc(2, 100); err != nil {
		t.Fatalf("TrackAlloc(2, 100): %v", err)
	}
	if err := tr.TrackAlloc(1, 50); err == nil {
		t.Fatalf("expected arena byte quota exceeded")
	}
	if err := tr.ExitArena(0); err != nil {
		t.Fatalf("ExitArena(0): %v", err)
	}
	if tr.ActiveArenas() != 0 {
		t.Fatalf("expected 0 active arenas after exit, got %d", tr.ActiveArenas())
	}
	if err := tr.ExitArena(0); err == nil {
		t.Fatalf("expected error on ExitArena when empty")
	}
	// ExitArena invalidates the arena lifetime ID and resets scoped arena bytes,
	// but MUST NOT release cumulative heap accounting so retained objects cannot bypass quotas.
	objs, bytes := tr.Snapshot()
	if objs != 2 || bytes != 100 {
		t.Fatalf("expected heap accounting preserved after ExitArena, got objs=%d bytes=%d", objs, bytes)
	}
	// Remaining quota allows only 1 more object (MaxHeapObjects=3).
	if err := tr.TrackAlloc(1, 100); err != nil {
		t.Fatalf("expected 1 remaining object alloc to succeed, got %v", err)
	}
	if err := tr.TrackAlloc(1, 1); err == nil {
		t.Fatalf("expected heap object quota exceeded")
	}
}

func TestArenaLIFOPromoteAndQuotaBypassBlocked(t *testing.T) {
	q := limits.DefaultQuotas()
	q.MaxHeapObjects = 10
	q.MaxHeapBytes = 512
	q.MaxArenaBytes = 256
	q.MaxOpenArenas = 2

	tr := NewTracker(q)
	id0, err := tr.EnterArena(0)
	if err != nil {
		t.Fatal(err)
	}
	id1, err := tr.EnterArena(1)
	if err != nil {
		t.Fatal(err)
	}
	// Non-LIFO exit MUST fail and preserve both open arenas.
	if err := tr.ExitArena(0); err == nil {
		t.Fatal("expected non-LIFO ExitArena(0) while arena 1 is active to fail")
	}
	if tr.ActiveArenas() != 2 || !tr.IsArenaAlive(id1) {
		t.Fatal("arena stack corrupted after rejected non-LIFO exit")
	}

	// Promote value from arena 1 clears ArenaID and validates matching localID.
	if err := tr.TrackAlloc(1, 64); err != nil {
		t.Fatal(err)
	}
	v := ListVal([]Value{IntVal(7)})
	v.ArenaID = id1
	if _, err := tr.PromoteValue(0, v); err == nil {
		t.Fatal("expected PromoteValue with mismatched localID to fail")
	}
	promoted, err := tr.PromoteValue(1, v)
	if err != nil {
		t.Fatalf("PromoteValue(1) failed: %v", err)
	}
	if promoted.ArenaID != 0 {
		t.Fatalf("expected promoted value to clear ArenaID, got %d", promoted.ArenaID)
	}

	// Exiting arena 1 marks id1 dead; CheckValueAlive must trap on unpromoted value.
	if err := tr.ExitArena(1); err != nil {
		t.Fatal(err)
	}
	if err := tr.CheckValueAlive(v); err == nil {
		t.Fatal("expected CheckValueAlive to reject value from exited arena")
	}
	if err := tr.CheckValueAlive(promoted); err != nil {
		t.Fatalf("expected promoted value to survive arena exit, got %v", err)
	}
	if err := tr.ExitArena(0); err != nil {
		t.Fatal(err)
	}
	if tr.IsArenaAlive(id0) {
		t.Fatal("expected arena 0 marked dead after exit")
	}

	// Repeated enter/alloc/exit MUST hit heap quota rather than bypassing it.
	hitLimit := false
	for i := 0; i < 20; i++ {
		if _, err := tr.EnterArena(0); err != nil {
			t.Fatal(err)
		}
		if err := tr.TrackAlloc(1, 64); err != nil {
			hitLimit = true
			_ = tr.ExitArena(0)
			break
		}
		if err := tr.ExitArena(0); err != nil {
			t.Fatal(err)
		}
	}
	if !hitLimit {
		t.Fatal("expected repeated enter/alloc/exit loop to hit heap quota limit")
	}
}
