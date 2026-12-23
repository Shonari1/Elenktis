# Elenktis Language & Request Proxy Guide

## 1. Purpose of Elenktis

Elenktis is a statically typed programming language and programmable **Request Proxy (RP)** platform implemented in Go. It combines two capabilities in a single compiled `.elen` module system:

1. **General-purpose, memory-safe application language** — Rust-inspired ownership and borrowing, `Result<T, Error>` / `Option<T>` error handling, structured concurrency (`TaskGroup`, `Channel`, `Mutex`, `RwLock`), and post-quantum cryptography primitives (`ML-DSA-65/87`, `ML-KEM-768`, `SHA-512`).
2. **Declarative, fail-closed Request Proxy DSL** — Compile-time verified reverse proxies (`backend`, `proxy`, `limits`, `request`, `hook`) that enforce strict HTTP normalization, authentication, RFC 9421 request signatures, replay protection, strict JSON/form/query/header schema validation, authorization policies, and sandboxed bytecode lifecycle hooks before any byte reaches your backend.

---

## 2. How Good Is the Syntax? (Honest Rating)

**Overall Rating: 8.5 / 10** for security-critical gateways and systems code.

### Strengths
* **Clean hybrid ergonomics:** Reads like a blend of Rust (`fn`, `let`/`var`, `match`, `Result`, `?`, `&`/`&mut`), Go (`module`, clean `import` paths, no semicolons), and TypeScript (`T?` optional shorthand).
* **Domain-native types & literals:** `UUID`, `Timestamp`, `Duration`, `URL`, `IPAddress`, `Bytes`, `16KB`, `2MB`, and `500ms`/`60s` are first-class language primitives—eliminating unit confusion in proxy specs.
* **Security baked into syntax:** Proxy routes look like clean declarative config (`request UpdateProfile { ... }`) but are statically type-checked, checked for route ambiguity, and compiled alongside pure `where` predicates and `authorize` expressions into one verified `.elrp` bundle.

### Quirks & Constraints to Know
* **Explicitness over brevity:** Functions and schema fields require explicit type signatures; hooks must be **synchronous** (`async fn` cannot be bound to a proxy `hook`).
* **Pure `where` & `authorize` expressions:** To prevent ReDoS and side-effect attacks, `where` constraints and `authorize` blocks only allow pure comparisons, arithmetic, boolean logic, and built-in string/length helpers (`length`, `contains`, `starts_with`, `ends_with`)—not arbitrary loops or regexes.
* **Single top-level style:** Every file starts with `module <name>`, followed by `import ...`, then declarations.

---

## 3. File Extensions & Project Artifacts

| Extension / File | Meaning | Purpose |
| :--- | :--- | :--- |
| **`.elen`** | Elenktis source file | Holds general code (`main.elen`) and/or proxy definitions (`proxy.elen`). |
| **`elen.toml`** | Project manifest | Defines project name, language version (`1.0`), build entry, and proxy source/artifact paths. |
| **`elen.lock`** | Dependency lockfile | Pins reproducible module/package state. |
| **`.elbc`** | Compiled bytecode | Compiled general-purpose Elenktis program bundle for the VM. |
| **`.elrp`** | Request Proxy bundle | Compiled, SHA-512 digested (and optionally ML-DSA-65 signed) proxy blueprint + sandboxed hook bytecode. **Keep private on proxy nodes.** |
| **`.manifest.json`** | Public route manifest | Client-safe JSON exported from `.elrp` (strips private backend origins/limits) to feed the Frontman TypeScript SDK. |
| **`.elpkg`** | Packaged archive | Distributable Elenktis project package. |

---

## 4. Core Language Syntax (`.elen`)

### File Header & Imports
Every `.elen` file begins with `module` and optional `import` statements (no quotes around module paths, no semicolons required):

```elenktis
module orders_service

import core.logging
import core.collections
import core.time
import proxy
import security.auth as auth
```

### Variables, Mutability & Types
* `const` — Compile-time typed constant: `const MAX_RETRIES: Int = 3`
* `let` — Immutable local binding: `let name: String = "alice"`
* `var` — Mutable local binding: `var count: Int = 0`
* `pub` — Exports a function, type, constant, backend, or proxy outside the module.

**Built-in Types:**
* **Integers:** `Int` (`I64`), `I8`, `I16`, `I32`, `I64`, `UInt` (`U64`), `U8`, `U16`, `U32`, `U64`
* **Floats & Primitives:** `F32`, `F64`, `Bool`, `String`, `Char`, `Bytes`
* **Network & Domain:** `UUID`, `Timestamp`, `Duration`, `URL`, `IPAddress`
* **Collections:** `List<T>` / `[T]`, `Array<T>`, `Map<K, V>`, `OrderedMap<K, V>`, `Set<T>`, `OrderedSet<T>`
* **Nullability & Errors:** `T?` or `Option<T>` (`Some(v)`, `None`), `Result<T, Error>` (`Ok(v)`, `Err(e)`)

### Functions, Structs, Enums & Control Flow

```elenktis
pub type User struct {
    pub id: UUID,
    name: String,
    nickname: String?,
}

pub type Role enum {
    Admin,
    Member(String),
}

pub fn greet(user: User) -> Result<String, Error> {
    if user.name.len() == 0 {
        return Err(Error("empty name"))
    }
    let label: String = user.nickname.unwrap_or(user.name)
    return Ok("Hello, " + label)
}
```

* Loops: `for item in items { ... }` and `while cond { ... }`
* Pattern matching: `match val { 0 => "zero", _ => "other" }`
* Cleanup: `defer resource.close()`
* Error propagation: `let data = parse_input(raw)?`

### Ownership & Concurrency
* Borrows use `&x` (shared read) and `&mut x` (exclusive write); borrowed references cannot be captured across `spawn` boundaries, and locks cannot be held across `await`.
* Structured concurrency uses `async fn`, `await`, `TaskGroup`, `Channel`, `Mutex`, `RwLock`, and `Shared`/`Weak`:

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

---

## 5. How to Write a Request Proxy

Yes—writing a proxy uses the exact same `.elen` module structure (`module ...` + `import proxy`), followed by four declarative blocks:

1. **`backend`** — Pins the upstream origin, TLS policy, bounded timeouts, connection pool cap, and disables redirects.
2. **`proxy`** — Sets listener `host:port`, default `use_backend`, mandatory `limits {}`, routes (`request`), and optional lifecycle `hook`s.
3. **`request`** — Defines an exact API contract (`id`, `method`, `path`, `content_type`, `authentication`, `signature`, `headers {}`, `query {}`, `body {}` with `where`, `unknown_fields`, `duplicate_fields`, `replay_protection {}`, `authorize {}`).
4. **`hook`** — Attaches pure synchronous Elenktis functions to lifecycle stages.

### Complete Annotated Example (`proxy.elen`)

```elenktis
module account_gateway

import proxy
import core.logging

// 1. Statically pinned upstream (prevents SSRF & open redirects)
pub backend AccountService {
    origin = "https://account.internal"
    tls = required
    connect_timeout = 2s
    request_timeout = 10s
    max_connections = 300
    allow_redirects = false
}

// 2. Sandboxed lifecycle hook (must be synchronous, receives immutable context)
fn guard_profile(ctx: HookContext, body: ValidatedBody) -> HookDecision {
    if ctx.tenant == "suspended" {
        return proxy.deny(403, "tenant suspended")
    }
    if body.has("role") && !ctx.has_role("admin") {
        return proxy.deny(403, "role escalation denied")
    }
    return proxy.allow()
}

// 3. Proxy listener, hard resource limits, routes, and hooks
pub proxy AccountProxy {
    listen = "0.0.0.0:9443"
    use_backend = AccountService

    // Mandatory bounded resource & DoS limits
    limits {
        max_header_bytes = 16KB
        max_body_bytes = 64KB
        max_response_bytes = 256KB
        max_query_bytes = 4KB
        max_concurrent_requests = 2000
        max_tasks_per_request = 8
        max_hook_fuel = 100000
        max_hook_memory = 2MB
        request_timeout = 10s
        queue_capacity = 500
        max_json_depth = 16
        max_array_items = 64
        rate_limit_rpm = 120
    }

    // 4. Strictly typed route contract
    request UpdateProfile {
        id = "account.update_profile.v1"
        method = POST
        path = "/v1/accounts/{id}/profile"
        content_type = "application/json"

        // Auth modes: jwt | oidc | session | mtls | introspection | none
        authentication = jwt
        // RFC 9421 post-quantum Proof-of-Possession signature: required | disabled
        signature = required

        headers {
            X-Correlation-Id: UUID?
        }

        query {
            dry_run: Bool?
        }

        body {
            name: String where length(name) >= 2 && length(name) <= 80
            age: U8 where age >= 13
            bio: String?
            role: String?
        }

        unknown_fields = reject
        duplicate_fields = reject

        replay_protection {
            enabled = true
            nonce_required = true
            max_age = 60s
            clock_skew = 5s
            store = distributed
        }

        authorize {
            subject.authenticated && subject.id == resource.owner_id
        }

        forward_to = AccountService
    }

    hook after_schema_validation = guard_profile
}
```

### Proxy Request Execution Pipeline
Every inbound request traverses these stages in order (failing closed before touching the backend):
1. **Admission Control** (`max_concurrent_requests`, `queue_capacity`) → `503` when saturated.
2. **HTTP Normalization** (HTTP/1.1+, path traversal/encoding checks, smuggling/header limits, trusted-proxy IP extraction).
3. **Canonical Routing** (matches exact `method` + canonical `path`; supports `{param}` and trailing `{rest...}`).
4. **Per-IP & Per-Subject Rate Limiting** (`rate_limit_rpm`).
5. **Authentication** (`jwt`/`oidc`, `session`, `mtls`, `introspection`, or `none`).
6. **RFC 9421 Signature & Replay Check** (`ML-DSA-65`/`87` or `HMAC-SHA-512` + `SHA-512` `Content-Digest` + single-use nonce).
7. **Strict Schema Validation** (no implicit string/number coercion, canonical re-encoding, `where` checks, rejects undeclared query/body data).
8. **Authorization Policy** (`authorize { ... }` against `subject.*`, `resource.*`, `request.*`).
9. **Sandboxed Lifecycle Hooks** (`after_authentication`, `after_schema_validation`, `before_forward`, `after_response`).
10. **Strict Allowlisted Forwarding** (only declared headers/query + canonical body + trace context reach the pinned backend, guarded by TLS 1.3 and a circuit breaker).

---

## 6. Best Practices for Good Code & Proxies

* **Always keep `unknown_fields = reject` and `duplicate_fields = reject`:** This guarantees undeclared query params, extra JSON keys, and bodies on body-less routes are blocked at the edge, and undeclared headers are stripped upstream.
* **Use tight scalar widths:** Prefer `U8`, `I32`, `UUID`, `URL`, `IPAddress`, `Timestamp`, and `Duration` in schemas instead of plain `Int`/`String` wherever values have natural domain bounds.
* **Pair `body {}` with explicit `content_type`:** The compiler rejects `body {}` without `content_type`; runtime only passes canonical JSON (`application/json`, `*+json`) or canonical `application/x-www-form-urlencoded` bodies and rejects unsupported structured types (`415`).
* **Keep `signature = required` on state-changing routes:** Ensure `replay_protection` uses `store = distributed` in multi-node production and wire `--replay-url` + `--replay-token`.
* **Write tiny, pure hooks:** Hooks run in an isolated fuel-metered sandbox (`max_hook_fuel`, `max_hook_memory`) with default-deny capabilities. Never attempt I/O or heavy loops inside hooks.
* **Never pass `.elrp` to frontend clients:** Export `.manifest.json` (`elen proxy build` / `elen proxy inspect --public-manifest`) for the TypeScript **Frontman** SDK so client browsers get pre-flight validation and RFC 9421 signing without seeing backend URLs or internal limits.

---

## 7. Essential CLI Commands

```bash
# Language workflow
elen check path/to/app.elen          # Type, ownership, and semantic checks
elen fmt --check path/to/app.elen    # Check canonical formatting
elen lint --strict path/to/app.elen  # Strict static lints

# Proxy build & inspection
elen proxy validate proxy.elen
elen proxy build proxy.elen -o dist/edge.elrp --manifest dist/edge.manifest.json
elen proxy inspect dist/edge.elrp

# Production execution (TLS 1.3 + X25519MLKEM768 enforced by default)
elen proxy run dist/edge.elrp \
  --tls-cert /etc/certs/edge.crt --tls-key /etc/certs/edge.key \
  --admin-listen 127.0.0.1:9444 --admin-token "$ELEN_ADMIN_TOKEN" \
  --config /etc/elenktis/runtime.json \
  --jwks-url https://idp.internal/.well-known/jwks.json --jwks-refresh 5m \
  --trusted-proxies 10.0.0.0/8 \
  --replay-url https://replay.internal/v1 --replay-token "$ELEN_REPLAY_TOKEN"

# Scaffolding, inspection, OpenAPI, client SDK, and live policy lifecycle
elen proxy init --template rest --out ./my-proxy
elen proxy lint dist/edge.elrp
elen proxy doctor dist/edge.elrp
elen proxy diff dist/old.elrp dist/new.elrp
elen proxy client-gen dist/edge.elrp --out src/api/client.ts --sdk-import ./frontman/index.ts
elen proxy openapi export dist/edge.elrp --out openapi.json
elen proxy openapi import openapi.json --out proxy.elen
elen proxy shadow --admin https://admin.internal:9444 --token-env ELEN_ADMIN_TOKEN --artifact dist/next.elrp
elen proxy promote --admin https://admin.internal:9444 --token-env ELEN_ADMIN_TOKEN --artifact dist/next.elrp
elen proxy rollback --admin https://admin.internal:9444 --token-env ELEN_ADMIN_TOKEN
```

---

## 8. Complete Documentation Index

- **Language & Standard Library:** [Language Reference](docs/language/README.md) · [Standard Library & VM Capabilities](docs/language/STDLIB.md) · [Grammar & EBNF](docs/grammar/README.md)
- **Request Proxy & Frontman:** [Proxy DSL & All 17 Policy Blocks](docs/proxy/README.md) · [Frontman TypeScript SDK](docs/proxy/FRONTMAN.md) · [Full CLI Reference](docs/proxy/CLI.md)
- **Runtime & Internals:** [Compiler Architecture](docs/compiler/README.md) · [Memory & Ownership](docs/memory/README.md) · [Structured Concurrency](docs/concurrency/README.md) · [Security Model](docs/security/README.md)
- **Operations:** [Deployment](docs/operations/DEPLOYMENT.md) · [Runbook](docs/operations/RUNBOOK.md) · [Security Review](docs/operations/SECURITY_REVIEW.md)
