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
	// After arena exit released objects/bytes, fresh heap alloc fits within limits.
	if err := tr.TrackAlloc(3, 200); err != nil {
		t.Fatalf("TrackAlloc(3, 200) after arena cleanup failed: %v", err)
	}
	if err := tr.TrackAlloc(1, 1); err == nil {
		t.Fatalf("expected heap object quota exceeded")
	}
}
