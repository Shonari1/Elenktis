# Elenktis Language Reference

Elenktis is a statically typed, memory-safe programming language with a first-class declarative Request Proxy DSL. Source files use the **`.elen`** extension and UTF-8 encoding (invalid UTF-8 is rejected by the lexer).

---

## 1. File Extensions & Artifacts

| Extension / File | Meaning | Description |
| :--- | :--- | :--- |
| `.elen` | Source file | Application code and/or Request Proxy declarations. |
| `elen.toml` | Project manifest | Project name, version, entry point, and proxy build config. |
| `elen.lock` | Lockfile | Reproducible dependency pinning. |
| `.elbc` | Bytecode artifact | Verified general-purpose bytecode for the Elenktis VM. |
| `.elrp` | Request Proxy artifact | Verified, SHA-512 digested (optionally ML-DSA-65 signed) proxy blueprint + sandboxed hook bytecode. Keep private to proxy nodes. |
| `.manifest.json` | Public manifest | Stripped client-safe route manifest emitted by `elen proxy build` for Frontman SDKs. |
| `.elpkg` | Package archive | Content-addressed distributable archive created by `elen package build`. |

---

## 2. Source File Structure & Imports

Every `.elen` file begins with exactly one `module` declaration, followed by optional `import` declarations, then top-level declarations:

```elenktis
module orders.service

import core.logging
import core.collections
import core.time
import proxy
import security.auth as auth
```

- Newlines terminate simple statements unless continued inside `()`, `[]`, `{}` or after a trailing continuation operator.
- Optional `;` terminators are accepted.
- Identifiers match `[A-Za-z_][A-Za-z0-9_]*`.
- Visibility: prefix any top-level declaration or struct field with `pub` to export it; omit `pub` for module-private scope.

---

## 3. Keywords

From `compiler/token/token.go`:

- **Modules & declarations:** `module`, `import`, `as`, `pub`, `async`, `fn`, `type`, `struct`, `enum`, `const`, `let`, `var`, `mut`
- **Control flow & expressions:** `return`, `if`, `else`, `while`, `for`, `in`, `match`, `break`, `continue`, `defer`, `await`, `where`
- **Literals:** `true`, `false`, `null`
- **Request Proxy DSL:** `backend`, `proxy`, `limits`, `request`, `body`, `query`, `headers`, `authorize`, `replay_protection`, `hook`
- **Context-sensitive policy blocks:** `load_balance`, `origin_pool`, `cors`, `security_headers`, `threat`, `response_policy`, `field_crypto`, `idempotency`, `upload`, `access`, `websocket`, `grpc`, `quota`, `rewrite`, `retry`, `cache`, `mirror`

---

## 4. Operators & Precedence (Highest to Lowest)

1. **Postfix:** `()`, `.`, `[]`, `?` (error propagation)
2. **Unary:** `!`, `-`, `+`, `&`, `&mut`, `*`, `await`
3. **Multiplicative:** `*`, `/`, `%`
4. **Additive:** `+`, `-`
5. **Comparison (non-chaining):** `<`, `<=`, `>`, `>=`
6. **Equality (non-chaining):** `==`, `!=`
7. **Logical AND:** `&&`
8. **Logical OR:** `||`

Assignment (`=`, `+=`, `-=`, `*=`, `/=`, `%=`) is a **statement**, not an expression.

---

## 5. Types

| Category | Types |
| :--- | :--- |
| **Signed integers** | `Int` (alias for `I64`), `I8`, `I16`, `I32`, `I64` |
| **Unsigned integers** | `UInt` (alias for `U64`), `U8`, `U16`, `U32`, `U64` |
| **Floating-point** | `F32`, `F64` |
| **Core primitives** | `Bool`, `String`, `Char`, `Bytes`, `()` (unit) |
| **Domain primitives** | `UUID`, `Timestamp`, `Duration`, `URL`, `IPAddress` |
| **Collections** | `[T]`, `Array<T>`, `List<T>`, `Map<K, V>`, `OrderedMap<K, V>`, `Set<T>`, `OrderedSet<T>` |
| **Optionality & errors** | `T?`, `Option<T>` (`Some(v)`, `None`), `Result<T, Error>` (`Ok(v)`, `Err(e)`) |
| **Concurrency** | `Task<T>`, `TaskGroup`, `Channel<T>`, `Mutex<T>`, `RwLock<T>`, `Shared<T>`, `Weak<T>` |
| **Unions & generics** | `A \| B`, `fn f<T: Bound>(x: T) -> T`, `type Box<T> struct { value: T }` |

**Domain literals:**
- Durations: `500ms`, `2s`, `5m`, `24h` (and `ns`, `us`, `µs`).
- Byte sizes: `4KB`, `16KB`, `1MB`, `2MB` (used in `limits` and policy blocks).

---

## 6. Bindings, Functions, Types & Lambdas

```elenktis
const MAX_RETRIES: Int = 3
let app_name: String = "orders"
var counter: Int = 0

pub type User struct {
    pub id: UUID,
    name: String,
    nickname: String?,
}

pub type Role enum {
    Admin,
    Member(String),
    Custom { scope: String },
}

pub type UserId = UUID

pub fn greet(user: User) -> Result<String, Error> {
    if user.name.len() == 0 {
        return Err(Error("empty name"))
    }
    let label: String = user.nickname.unwrap_or(user.name)
    return Ok("Hello, " + label)
}

// Lambda expression
let double = |x: Int| -> Int { return x * 2 }
```

- Top-level globals (`let` / `var`) require explicit type annotations.
- Local `let` / `var` may omit the type annotation when inferred.
- Functions bound to proxy `hook` stages **must be synchronous** (`async fn` is rejected).

---

## 7. Control Flow & Resource Cleanup

```elenktis
for item in items {
    if item == "skip" { continue }
    if item == "stop" { break }
}

while count > 0 {
    count -= 1
}

let label: String = match code {
    200 | 204 => "ok",
    404 => "not_found",
    n if n >= 500 => "server_error",
    _ => "other",
}

defer conn.close()
let parsed = decode(raw)?
```

---

## 8. Related Guides

- [Standard Library & VM Capabilities](STDLIB.md)
- [Memory & Ownership Model](../memory/README.md)
- [Structured Concurrency](../concurrency/README.md)
- [Request Proxy DSL & Policy Reference](../proxy/README.md)
- [Formal EBNF Grammar](../grammar/elenktis.ebnf)
