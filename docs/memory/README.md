# Memory & Ownership Model

Elenktis enforces compile-time memory safety in `compiler/ownership/` paired with bounded arena/heap execution in `vm/memory/` and `vm/limits/`.

---

## 1. Compile-Time Ownership Rules (`compiler/ownership/`)

- **Single owner by default:** Owned values move when assigned or passed unless copied or borrowed. Use-after-move is rejected at compile time.
- **Shared borrows (`&T`):** Multiple simultaneous read-only references are permitted when no exclusive borrow is active.
- **Exclusive borrows (`&mut T`):** At most one mutable reference may exist at a time, and no shared borrow may coexist with it.
- **No escaping borrows:** Borrowed references (`&T` / `&mut T`) cannot be returned past their referent's lifetime or captured across `spawn` boundaries.
- **Lock-across-`await` prevention:** Holding a `Mutex` or `RwLock` guard across an `await` suspension point is rejected to prevent deadlocks.
- **Deterministic cleanup:** `defer <expr>` guarantees resource cleanup runs when exiting the enclosing scope.

---

## 2. Runtime Memory Safety (`vm/memory/`, `vm/limits/`)

- **Bounded heap & object caps:** Every VM execution enforces `MaxHeapObjects` (`65,536` default / `2,048` hook) and `MaxHeapBytes` (`32 MiB` default / `2 MiB` hook).
- **Scoped arenas:** Temporary allocations are capped by `MaxArenaBytes` and `MaxOpenArenas`.
- **Bounded byte buffers:** `stdlib/core.BoundedBuffer` enforces an explicit byte capacity on every write.
- **Stack & call-depth limits:** `MaxCallDepth` and `MaxStackSlots` prevent stack overflows.
- **Fuel & wall-clock deadlines:** `Meter.ConsumeFuel` and `Meter.CheckCancel` terminate runaway computations deterministically with `ELEN_VM_RESOURCE_LIMIT`.
