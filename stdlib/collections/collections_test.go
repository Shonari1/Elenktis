package collections

import "testing"

func eqStr(a, b string) bool { return a == b }

func TestSetAndMapOperations(t *testing.T) {
	var set []string
	var added bool
	set, added = SetInsert(set, "alpha", eqStr)
	if !added {
		t.Fatalf("expected insert alpha")
	}
	set, added = SetInsert(set, "alpha", eqStr)
	if added || len(set) != 1 {
		t.Fatalf("expected duplicate alpha ignored")
	}
	set, _ = SetInsert(set, "beta", eqStr)
	if !SetContains(set, "beta", eqStr) {
		t.Fatalf("expected beta in set")
	}
	set, removed := SetRemove(set, "alpha", eqStr)
	if !removed || len(set) != 1 || set[0] != "beta" {
		t.Fatalf("unexpected set after remove: %v", set)
	}

	var entries []Pair[string, int]
	entries = MapInsert(entries, "k1", 10, eqStr)
	entries = MapInsert(entries, "k2", 20, eqStr)
	entries = MapInsert(entries, "k1", 99, eqStr)
	if v, ok := MapGet(entries, "k1", eqStr); !ok || v != 99 {
		t.Fatalf("expected k1=99, got %d ok=%v", v, ok)
	}
	entries, removed = MapRemove(entries, "k1", eqStr)
	if !removed || len(entries) != 1 || entries[0].Key != "k2" {
		t.Fatalf("unexpected map after remove: %+v", entries)
	}
}
