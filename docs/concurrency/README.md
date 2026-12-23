# Structured Concurrency

Elenktis provides bounded, deadlock-resistant structured concurrency via `runtime/concurrency/` and `vm/scheduler/`, exposed in `.elen` through `core.concurrency` and `async`/`await`.

---

## 1. Language Primitives

```elenktis
pub async fn run_work() -> Result<Int, Error> {
    let tg: TaskGroup = concurrency.task_group()
    let ch: Channel<Int> = concurrency.channel_buffered(4)

    let t: Task<()> = tg.spawn(|| -> () {
        let _ = await ch.send(42)
        ch.close()
    })

    await t
    tg.wait()?
    return Ok(42)
}
```

- **`async fn` / `await`:** Cooperative async execution integrated with VM yield intervals (`YieldInterval`).
- **`TaskGroup`:** Scoped task supervision — child tasks are bounded by `MaxTasks` and cancelled/awaited together via `tg.wait()`.
- **`Channel<T>`:** Unbuffered (`channel()`) or bounded buffered (`channel_buffered(cap)`) channels capped by `MaxChannelCapacity`.
- **`Mutex<T>` / `RwLock<T>`:** Synchronized shared state; guards must never be held across `await`.
- **`Shared<T>` / `Weak<T>`:** Reference-counted shared ownership across tasks (`concurrency.shared(val)`).
- **Cancellation & timeouts:** `after(duration)`, `sleep(duration)`, `with_timeout(...)`, `select_recv(...)`, `select_timeout(...)`, and `is_cancelled()`.

---

## 2. Runtime Safeguards (`runtime/concurrency/`)

- **Bounded worker pool:** `Pool` limits active OS/goroutine workers (`MaxWorkers`: `32` default, `4` hooks) and queues.
- **Context propagation:** Cancelling a parent task or hitting a VM deadline cancels all child tasks in its `TaskGroup`.
- **No async hooks:** Proxy lifecycle `hook` handlers are strictly synchronous (`async fn` is rejected at compile time) to guarantee deterministic latency budgets.
