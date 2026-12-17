package resources

import (
	stderrors "errors"
	"fmt"
	"net/http"
	"sync"

	"elenktis/runtime/errors"
)

// DefaultMaxResources limits simultaneously tracked open resources per VM/registry.
const DefaultMaxResources = 4096

// Closer represents an explicitly closeable Elenktis runtime resource.
type Closer interface {
	Close() error
}

type entry struct {
	id     uint64
	kind   string
	closed bool
	closer func() error
}

// Registry tracks open closeable handles so deterministic cleanup and panic/timeout
// teardown can close every outstanding resource idempotently.
type Registry struct {
	mu      sync.Mutex
	maxOpen int
	nextID  uint64
	items   map[uint64]*entry
}

// NewRegistry creates a bounded resource tracker.
func NewRegistry(maxOpen int) *Registry {
	if maxOpen <= 0 {
		maxOpen = DefaultMaxResources
	}
	return &Registry{
		maxOpen: maxOpen,
		items:   make(map[uint64]*entry),
	}
}

// Register binds a new close callback and returns its unique handle ID.
func (r *Registry) Register(kind string, closer func() error) (uint64, error) {
	if closer == nil {
		return 0, errors.New(errors.CodeVMTrap, http.StatusInternalServerError, "cannot register nil resource closer")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.items) >= r.maxOpen {
		return 0, errors.New(errors.CodeVMResourceLimit, http.StatusServiceUnavailable,
			fmt.Sprintf("open resource limit %d exceeded", r.maxOpen))
	}
	r.nextID++
	id := r.nextID
	r.items[id] = &entry{
		id:     id,
		kind:   kind,
		closer: closer,
	}
	return id, nil
}

// CloseHandle idempotently closes and removes resource handle id.
func (r *Registry) CloseHandle(id uint64) error {
	r.mu.Lock()
	ent, ok := r.items[id]
	if !ok {
		r.mu.Unlock()
		return nil
	}
	if ent.closed {
		r.mu.Unlock()
		return nil
	}
	ent.closed = true
	delete(r.items, id)
	closer := ent.closer
	r.mu.Unlock()

	return runSafeClose(closer)
}

// ActiveCount returns the number of currently unclosed registered handles.
func (r *Registry) ActiveCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.items)
}

// CloseAll closes all remaining open resources in reverse registration order.
func (r *Registry) CloseAll() error {
	r.mu.Lock()
	list := make([]*entry, 0, len(r.items))
	for _, ent := range r.items {
		if !ent.closed {
			ent.closed = true
			list = append(list, ent)
		}
	}
	r.items = make(map[uint64]*entry)
	r.mu.Unlock()

	// Sort descending by ID for deterministic LIFO closing.
	for i := 0; i < len(list); i++ {
		for j := i + 1; j < len(list); j++ {
			if list[j].id > list[i].id {
				list[i], list[j] = list[j], list[i]
			}
		}
	}

	var errs []error
	for _, ent := range list {
		if err := runSafeClose(ent.closer); err != nil {
			errs = append(errs, err)
		}
	}
	return stderrors.Join(errs...)
}

// DeferStack executes deferred cleanup hooks in strict LIFO order while preserving primaryErr.
type DeferStack struct {
	fns []func() error
}

// Push appends a cleanup callback to run on scope exit.
func (d *DeferStack) Push(fn func() error) {
	if fn != nil {
		d.fns = append(d.fns, fn)
	}
}

// Run executes all pushed defers in LIFO order, preserving primaryErr if non-nil.
func (d *DeferStack) Run(primaryErr error) error {
	var cleanupErrs []error
	for i := len(d.fns) - 1; i >= 0; i-- {
		if err := runSafeClose(d.fns[i]); err != nil {
			cleanupErrs = append(cleanupErrs, err)
		}
	}
	d.fns = nil
	if primaryErr != nil {
		return primaryErr
	}
	return stderrors.Join(cleanupErrs...)
}

func runSafeClose(fn func() error) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = errors.New(errors.CodeVMTrap, http.StatusInternalServerError,
				fmt.Sprintf("resource cleanup panicked safely: %v", rec))
		}
	}()
	return fn()
}
