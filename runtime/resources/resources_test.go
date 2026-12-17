package resources

import (
	stderrors "errors"
	"reflect"
	"testing"
)

func TestRegistryLIFOIdempotentAndBounded(t *testing.T) {
	reg := NewRegistry(2)
	var order []string
	id1, err := reg.Register("conn", func() error { order = append(order, "1"); return nil })
	if err != nil {
		t.Fatal(err)
	}
	id2, err := reg.Register("file", func() error { order = append(order, "2"); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Register("extra", func() error { return nil }); err == nil {
		t.Fatalf("expected resource limit error")
	}

	if err := reg.CloseHandle(id1); err != nil {
		t.Fatal(err)
	}
	if err := reg.CloseHandle(id1); err != nil {
		t.Fatalf("idempotent close failed: %v", err)
	}
	if reg.ActiveCount() != 1 {
		t.Fatalf("expected 1 active resource, got %d", reg.ActiveCount())
	}
	if err := reg.CloseAll(); err != nil {
		t.Fatal(err)
	}
	_ = id2
	if !reflect.DeepEqual(order, []string{"1", "2"}) {
		t.Fatalf("unexpected close order: %v", order)
	}
	if reg.ActiveCount() != 0 {
		t.Fatalf("expected 0 active resources after CloseAll")
	}
}

func TestDeferStackLIFOAndPreservesPrimaryError(t *testing.T) {
	var ds DeferStack
	var order []int
	ds.Push(func() error { order = append(order, 1); return stderrors.New("cleanup 1") })
	ds.Push(func() error { order = append(order, 2); panic("boom") })
	ds.Push(func() error { order = append(order, 3); return nil })

	primary := stderrors.New("primary failure")
	out := ds.Run(primary)
	if out != primary {
		t.Fatalf("expected primary error to be preserved, got %v", out)
	}
	if !reflect.DeepEqual(order, []int{3, 2, 1}) {
		t.Fatalf("expected LIFO [3 2 1], got %v", order)
	}
}
