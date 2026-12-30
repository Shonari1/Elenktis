package memory

import (
	"fmt"
	"net/http"
	"sync"

	"elenktis/runtime/errors"
	"elenktis/vm/limits"
)

// ArenaScope records active scoped allocation bounds for one lexical arena block.
type ArenaScope struct {
	ID      uint64
	LocalID uint16
	Bytes   uint64
	Objects int
}

// Tracker enforces Elenktis VM heap, object, and arena quotas across execution.
type Tracker struct {
	mu           sync.Mutex
	quotas       limits.Quotas
	heapObjects  int
	heapBytes    uint64
	arenaBytes   uint64
	nextArenaID  uint64
	activeArenas []ArenaScope
	arenaLive    map[uint64]bool
}

// NewTracker constructs a bounded memory/arena quota tracker.
func NewTracker(q limits.Quotas) *Tracker {
	if q.MaxHeapObjects <= 0 {
		q.MaxHeapObjects = limits.DefaultQuotas().MaxHeapObjects
	}
	if q.MaxHeapBytes == 0 {
		q.MaxHeapBytes = limits.DefaultQuotas().MaxHeapBytes
	}
	if q.MaxArenaBytes == 0 {
		q.MaxArenaBytes = limits.DefaultQuotas().MaxArenaBytes
	}
	if q.MaxOpenArenas <= 0 {
		q.MaxOpenArenas = limits.DefaultQuotas().MaxOpenArenas
	}
	return &Tracker{quotas: q, arenaLive: make(map[uint64]bool)}
}

// TrackAlloc reserves objects and byte quota against the VM heap (and active top arena).
func (t *Tracker) TrackAlloc(objects int, bytes uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if objects < 0 {
		return errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "invalid negative object allocation")
	}
	if objects > t.quotas.MaxHeapObjects-t.heapObjects {
		return errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
			fmt.Sprintf("VM heap object quota exceeded (%d + %d > %d)", t.heapObjects, objects, t.quotas.MaxHeapObjects))
	}
	if bytes > t.quotas.MaxHeapBytes-t.heapBytes {
		return errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
			fmt.Sprintf("VM heap byte quota exceeded (%d + %d > %d)", t.heapBytes, bytes, t.quotas.MaxHeapBytes))
	}
	if n := len(t.activeArenas); n > 0 {
		if bytes > t.quotas.MaxArenaBytes-t.arenaBytes {
			return errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
				fmt.Sprintf("VM arena byte quota exceeded (%d + %d > %d)", t.arenaBytes, bytes, t.quotas.MaxArenaBytes))
		}
		t.activeArenas[n-1].Objects += objects
		t.activeArenas[n-1].Bytes += bytes
		t.arenaBytes += bytes
	}
	t.heapObjects += objects
	t.heapBytes += bytes
	return nil
}

// EnterArena opens a bounded scoped arena tied to localID.
func (t *Tracker) EnterArena(localID uint16) (uint64, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.activeArenas) >= t.quotas.MaxOpenArenas {
		return 0, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
			fmt.Sprintf("open arena limit %d exceeded", t.quotas.MaxOpenArenas))
	}
	t.nextArenaID++
	id := t.nextArenaID
	t.activeArenas = append(t.activeArenas, ArenaScope{ID: id, LocalID: localID})
	if t.arenaLive == nil {
		t.arenaLive = make(map[uint64]bool)
	}
	t.arenaLive[id] = true
	return id, nil
}

// ExitArena enforces strict LIFO scope matching, invalidates the arena lifetime ID,
// and resets scoped arena bytes WITHOUT releasing cumulative VM heap accounting
// so retained values can never bypass heap quotas.
func (t *Tracker) ExitArena(localID uint16) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(t.activeArenas)
	if n == 0 {
		return errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "arena exit on empty arena stack")
	}
	top := t.activeArenas[n-1]
	if top.LocalID != localID {
		return errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
			fmt.Sprintf("arena exit local ID mismatch: active %d, got %d", top.LocalID, localID))
	}
	t.activeArenas = t.activeArenas[:n-1]
	delete(t.arenaLive, top.ID)
	if t.arenaBytes >= top.Bytes {
		t.arenaBytes -= top.Bytes
	} else {
		t.arenaBytes = 0
	}
	return nil
}

// PromoteArena validates that localID matches the top active arena and transfers bytes
// from the scoped arena counter to persistent heap lifetime (heapBytes stays charged).
func (t *Tracker) PromoteArena(localID uint16, bytes uint64) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(t.activeArenas)
	if n == 0 {
		return errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "arena promote on empty arena stack")
	}
	top := &t.activeArenas[n-1]
	if top.LocalID != localID {
		return errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
			fmt.Sprintf("arena promote local ID mismatch: active %d, got %d", top.LocalID, localID))
	}
	if top.Bytes >= bytes {
		top.Bytes -= bytes
		if t.arenaBytes >= bytes {
			t.arenaBytes -= bytes
		}
	} else {
		if t.arenaBytes >= top.Bytes {
			t.arenaBytes -= top.Bytes
		}
		top.Bytes = 0
	}
	return nil
}

// ActiveArenaID returns the ID of the innermost open arena, or 0 if none is active.
func (t *Tracker) ActiveArenaID() uint64 {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if n := len(t.activeArenas); n > 0 {
		return t.activeArenas[n-1].ID
	}
	return 0
}

// IsArenaAlive reports whether arenaID corresponds to a currently open arena scope.
func (t *Tracker) IsArenaAlive(arenaID uint64) bool {
	if arenaID == 0 || t == nil {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.arenaLive[arenaID]
}

// ActiveArenas returns how many arenas are currently open.
func (t *Tracker) ActiveArenas() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.activeArenas)
}

// Snapshot returns current tracked heap objects and bytes.
func (t *Tracker) Snapshot() (objects int, bytes uint64) {
	if t == nil {
		return 0, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.heapObjects, t.heapBytes
}

// EstimateValueBytes estimates bounded storage weight of v for quota billing.
func EstimateValueBytes(v Value) uint64 {
	switch v.Kind {
	case ValString:
		return 32 + uint64(len(v.Str))
	case ValBytes:
		return 32 + uint64(len(v.Bytes))
	case ValArray, ValList:
		if v.Items == nil {
			return 32
		}
		return 48 + uint64(len(*v.Items))*32
	case ValMap:
		if v.MapItems == nil {
			return 48
		}
		return 48 + uint64(len(*v.MapItems))*64
	case ValStruct, ValProxyObj:
		if v.Struct == nil {
			return 48
		}
		return 48 + uint64(len(v.Struct.Fields))*48
	case ValEnum:
		if v.Enum == nil {
			return 32
		}
		return 48 + uint64(len(v.Enum.Args))*32
	case ValOpaque:
		return 128
	default:
		return 32
	}
}
