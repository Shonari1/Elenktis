# Request Proxy DSL & Policy Reference

Elenktis Request Proxies are declared inside `.elen` files, compiled with static security validation into SHA-512 digested (optionally ML-DSA-65 signed) `.elrp` bundles, and served by the hardened `proxy/` runtime.

---

## 1. Execution Pipeline (Fail-Closed Order)

Every inbound HTTP request passes through these stages before touching any upstream backend:

1. **Admission control** (`max_concurrent_requests`, `queue_capacity`) → `503` when saturated.
2. **HTTP normalization** (HTTP/1.1+, traversal/encoding checks, smuggling/header limits, trusted-proxy client IP extraction).
3. **Canonical routing** (exact `method` + canonical `path`; supports `{param}` and trailing `{rest...}`).
4. **Rate limiting & quotas** (per-IP / per-subject RPM, `quota` cost/burst/daily limits).
5. **Authentication** (`jwt`, `oidc`, `session`, `mtls`, `introspection`, or `none`; supports live JWKS rotation via `--jwks-url`).
6. **RFC 9421 signature & replay verification** (ML-DSA-65/87 or HMAC-SHA-512, SHA-512 `Content-Digest`, single-use nonce, duplicate single-value header rejection).
7. **Strict schema validation** (no implicit coercion, `where` predicates, canonical re-encoding, rejects unknown/duplicate fields).
8. **Authorization** (`authorize { ... }` over `subject.*`, `resource.*`, `request.*`).
9. **Sandboxed lifecycle hooks** (`after_authentication`, `after_schema_validation`, `before_forward`, `after_response`).
10. **Allowlisted forwarding & response policies** (rewrite, cache, retry on GET/HEAD, non-blocking mirror, response stripping/redaction, TLS 1.3 + circuit breaker).

---

## 2. Core Declarations

### `backend`
```elenktis
pub backend ApiService {
    origin = "https://api.internal"   // or alias: upstream
    tls = required                    // required | optional | disabled
    connect_timeout = 2s
    request_timeout = 10s
    max_connections = 300
    allow_redirects = false
    insecure_allow_http = false       // required only for non-loopback http://
}
```
Also supports repeatable `origin_pool {}` and single `load_balance {}` blocks (see Section 3).

### `proxy`
```elenktis
pub proxy Edge {
    listen = "0.0.0.0:9443"
    use_backend = ApiService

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

    hook after_schema_validation = guard_request
}
```
Supported proxy-level policy blocks: `cors`, `security_headers`, `threat`, `cache`, `mirror`.

### `request`
```elenktis
request CreateOrder {
    id = "orders.create.v1"
    method = POST                     // GET | POST | PUT | PATCH | DELETE | HEAD | OPTIONS
    path = "/v1/orders/{order_id}"
    content_type = "application/json" // required when body {} is declared
    authentication = jwt              // jwt | oidc | session | mtls | introspection | none
    signature = required              // required | disabled
    unknown_fields = reject           // reject | ignore
    duplicate_fields = reject         // reject | ignore
    forward_to = ApiService

    headers { X-Correlation-Id: UUID? }
    query   { dry_run: Bool? }
    body    { amount: I64 where amount > 0 }

    replay_protection {
        enabled = true
        nonce_required = true
        max_age = 60s                 // alias: window
        clock_skew = 5s
        store = distributed           // distributed | memory
    }

    authorize {
        subject.authenticated && subject.id == resource.owner_id
    }
}
```
Supported request-level policy blocks: `response_policy`, `field_crypto`, `idempotency`, `upload`, `access`, `websocket`, `grpc`, `quota`, `rewrite`, `retry`, `cache`, `mirror`.

---

## 3. Complete Policy Block Reference (All 17 Blocks)

### Backend Policy Blocks

| Block | Properties & Types | Compile-Time Invariants |
| :--- | :--- | :--- |
| **`origin_pool`** *(repeatable)* | `origin`: String, `weight`: Int, `region`: String, `health_path`: String, `canary`: Bool, `insecure_allow_http`: Bool | `origin` required & valid URL; non-loopback `http://` forbidden unless `insecure_allow_http = true`; `weight > 0`. |
| **`load_balance`** | `strategy`: Ident/String, `local_region`: String, `canary_percent`: Int, `health_interval`: Duration, `health_timeout`: Duration | `strategy` in `round_robin`, `weighted`, `least_latency`, `region_affinity`; `canary_percent` in `0..100`. |

### Proxy Policy Blocks

| Block | Properties & Types | Compile-Time Invariants |
| :--- | :--- | :--- |
| **`cors`** | `allow_origins`: `[String]`, `allow_methods`: `[String]`, `allow_headers`: `[String]`, `expose_headers`: `[String]`, `allow_credentials`: Bool, `max_age_seconds`: Int | Wildcard `"*"` cannot be combined with `allow_credentials = true`; `max_age_seconds >= 0`. |
| **`security_headers`** | `csp`: String, `hsts`: String, `permissions_policy`: String, `referrer_policy`: String, `x_frame_options`: String | String literals only. |
| **`threat`** | `enabled`: Bool, `block_threshold`: Int, `tarpit_threshold`: Int, `tarpit_delay`: Duration, `cooldown`: Duration | `block_threshold > 0`, `tarpit_threshold > 0`. |

### Shared Policy Blocks (Proxy or Request)

| Block | Properties & Types | Compile-Time Invariants |
| :--- | :--- | :--- |
| **`cache`** | `enabled`: Bool, `ttl`: Duration, `max_entries`: Int, `max_object_bytes`: Size, `vary_headers`: `[String]`, `respect_etag`: Bool | `ttl`, `max_entries`, and `max_object_bytes` must be `> 0`. Intended for unauthenticated GET routes. |
| **`mirror`** | `enabled`: Bool, `target`: String, `sample_percent`: Int, `timeout`: Duration, `insecure_allow_http`: Bool | Valid `target` URL; non-loopback `http://` forbidden unless `insecure_allow_http = true`; `sample_percent` in `0..100`; `timeout > 0`. |

### Request Policy Blocks

| Block | Properties & Types | Compile-Time Invariants |
| :--- | :--- | :--- |
| **`response_policy`** | `allow_fields`: `[String]`, `strip_fields`: `[String]`, `redact_fields`: `[String]`, `redact_patterns`: Bool | Field lists must be string arrays. |
| **`field_crypto`** | `encrypt_fields`: `[String]`, `tokenize_fields`: `[String]`, `detokenize_response_fields`: `[String]` | Field lists must be string arrays. |
| **`idempotency`** | `required`: Bool, `header`: String, `ttl`: Duration, `store`: Ident/String | `store` must be `distributed` or `memory`. |
| **`upload`** | `allowed_mime`: `[String]`, `max_gzip_ratio`: Int, `max_decompressed_bytes`: Size, `require_digest`: Bool | `max_gzip_ratio > 0`, `max_decompressed_bytes > 0`. |
| **`access`** | `required`: Bool, `require_managed_device`: Bool, `min_os_version`: String, `max_cert_age`: Duration, `allowed_groups`: `[String]` | Literal types strictly checked. |
| **`websocket`** | `enabled`: Bool, `allowed_origins`: `[String]`, `max_frame_bytes`: Size, `messages_per_minute`: Int, `allowed_json_fields`: `[String]` | `max_frame_bytes > 0`, `messages_per_minute > 0`. |
| **`grpc`** | `enabled`: Bool, `allowed_methods`: `[String]`, `max_message_bytes`: Size, `max_timeout`: Duration | `max_message_bytes > 0`. |
| **`quota`** | `cost`: Int, `tier`: String, `burst`: Int, `window_rpm`: Int, `daily_limit`: Int | `cost`, `burst`, `window_rpm`, `daily_limit` must be `> 0`. |
| **`rewrite`** | `strip_prefix`: String, `add_headers`: `Map<String, String>`, `strip_headers`: `[String]`, `rename_headers`: `Map<String, String>`, `allow_query_params`: `[String]` | `strip_prefix` must start with `/`. Cannot modify or rename into protected headers: `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade`, `TE`, `Trailer`, `Keep-Alive`, `Proxy-Connection`, `Proxy-Auth`, `Authorization`, `Cookie`, `Set-Cookie`, `X-Forwarded-For`, `X-Real-IP`. |
| **`retry`** | `enabled`: Bool, `max_attempts`: Int, `base_delay`: Duration, `max_delay`: Duration, `retry_on_status`: `[Int]`, `budget_percent`: Int | `max_attempts` in `1..5`; `budget_percent` in `0..100`; `base_delay > 0`, `max_delay > 0`. Applies to idempotent GET/HEAD only. |

---

## 4. Lifecycle Hooks

Attach synchronous Elenktis functions via `hook <stage> = <fn_name>`:

- `after_authentication`
- `after_schema_validation`
- `before_forward`
- `after_response`

Hooks run under `HookSandboxPolicy()` and `HookSandboxQuotas()` (default 50,000 fuel, 2 MB heap, 50 ms deadline, no network/filesystem/concurrency). Credential headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, and `X-Elenktis-Internal-*`) are automatically stripped before entering the hook. Hooks return `proxy.allow()` or `proxy.deny(status, message)`.

---

## 5. Policy Lint Rules (`elen proxy lint` / `elen proxy doctor`)

`proxy/blueprint/lint.go` checks compiled manifests for:
- `plaintext-backend`
- `oversized-timeout`
- `missing-security-headers`
- `wildcard-cors`
- `unauthenticated-mutation`
- `missing-idempotency`
- `ineffective-cache`
- `ineffective-retry`
- `tight-header-limit`

---

## 6. Runtime Error Codes

All public error responses use sanitized envelopes backed by `runtime/errors/errors.go`:

`ELEN_PROXY_MALFORMED_REQUEST`, `ELEN_PROXY_AUTH_FAILED`, `ELEN_PROXY_SIGNATURE_INVALID`, `ELEN_PROXY_FORBIDDEN`, `ELEN_PROXY_ROUTE_NOT_FOUND`, `ELEN_PROXY_REPLAY_DETECTED`, `ELEN_PROXY_PAYLOAD_TOO_LARGE`, `ELEN_PROXY_UNSUPPORTED_MEDIA`, `ELEN_PROXY_SCHEMA_INVALID`, `ELEN_PROXY_RATE_LIMITED`, `ELEN_PROXY_BAD_UPSTREAM`, `ELEN_PROXY_UNAVAILABLE`, `ELEN_PROXY_UPSTREAM_TIMEOUT`, `ELEN_VM_RESOURCE_LIMIT`, `ELEN_VM_TRAP`, `ELEN_PROXY_HOOK_REJECTED`, `ELEN_ARTIFACT_CORRUPTED`.
