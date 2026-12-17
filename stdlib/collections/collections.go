package collections

// SetInsert inserts v into items if not already present according to eq.
// Returns the updated slice and whether v was newly inserted.
func SetInsert[T any](items []T, v T, eq func(T, T) bool) ([]T, bool) {
	for _, cur := range items {
		if eq(cur, v) {
			return items, false
		}
	}
	return append(items, v), true
}

// SetContains reports whether v exists in items according to eq.
func SetContains[T any](items []T, v T, eq func(T, T) bool) bool {
	for _, cur := range items {
		if eq(cur, v) {
			return true
		}
	}
	return false
}

// SetRemove removes the first matching element from items while preserving order.
func SetRemove[T any](items []T, v T, eq func(T, T) bool) ([]T, bool) {
	for i, cur := range items {
		if eq(cur, v) {
			out := make([]T, 0, len(items)-1)
			out = append(out, items[:i]...)
			out = append(out, items[i+1:]...)
			return out, true
		}
	}
	return items, false
}

// Pair stores a key-value entry for deterministic ordered maps.
type Pair[K any, V any] struct {
	Key   K
	Value V
}

// MapGet looks up key in entries using eq.
func MapGet[K any, V any](entries []Pair[K, V], key K, eq func(K, K) bool) (V, bool) {
	for _, en := range entries {
		if eq(en.Key, key) {
			return en.Value, true
		}
	}
	var zero V
	return zero, false
}

// MapInsert updates an existing key or appends a new entry deterministically.
func MapInsert[K any, V any](entries []Pair[K, V], key K, val V, eq func(K, K) bool) []Pair[K, V] {
	for i := range entries {
		if eq(entries[i].Key, key) {
			entries[i].Value = val
			return entries
		}
	}
	return append(entries, Pair[K, V]{Key: key, Value: val})
}

// MapRemove removes key from entries while preserving remaining order.
func MapRemove[K any, V any](entries []Pair[K, V], key K, eq func(K, K) bool) ([]Pair[K, V], bool) {
	for i := range entries {
		if eq(entries[i].Key, key) {
			out := make([]Pair[K, V], 0, len(entries)-1)
			out = append(out, entries[:i]...)
			out = append(out, entries[i+1:]...)
			return out, true
		}
	}
	return entries, false
}
