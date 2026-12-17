# Elenktis 1.0 Stage 15 Security Model & Threat Control Review

Audit mapping Section 13 threats and invariants to concrete verified code modules.

| Threat (Section 13.1) | Enforced Control | Verified Package(s) |
|---|---|---|
| Malformed requests & smuggling | HTTP/1.1+ enforcement, Host uniqueness, stripped hop-by-hop/forwarded headers, duplicate Content-Length/Transfer-Encoding rejection | `proxy/normalize` |
| Path traversal & route ambiguity | Canonical lexical dot-segment resolution, percent-encoding normalization, static unambiguous route AST | `proxy/normalize`, `proxy/router` |
| Request & payload tampering | RFC 9421 HTTP signatures (`ML-DSA-65`, `ML-DSA-87`, `HMAC-SHA512`), SHA-512 `Content-Digest`, `@target-uri`/`@method`/`@authority` binding | `proxy/signatures`, `frontman/typescript` |
| Replay attacks (single & multi-node) | Bounded TTL nonce store & atomic shared `DistributedStore` (`FileKVBackend` / `HTTPBackend`); outages fail closed with `503` | `proxy/replay` |
| Authentication / session key theft | Strict algorithm allowlist (`none`/`weak` forbidden), mTLS, session PoP, issuer/audience checks | `proxy/authentication` |
| Object/property authorization bypass & tenant isolation | Pure compiled AST `authorize` predicates with `subject`/`resource`/`tenant` isolation evaluated before forwarding | `proxy/authorization` |
| SSRF & DNS rebinding | Static `.elen` backend definitions, disallowed literals/redirects, resolved-IP pinning rejecting loopback/link-local/RFC1918 unless explicitly opted in for dev/tests | `proxy/backend`, `proxy/transport`, `stdlib/network` |
| Hook sandbox escape & resource DoS | Isolated ephemeral VM per hook, `HookSandboxPolicy()` (zero default capabilities), fuel/heap/stack/task/deadline caps, credential header stripping, panic isolation | `proxy/hooks`, `vm/capabilities`, `vm/limits` |
| Artifact tampering & embedded secrets | SHA-512 section container verification, optional ML-DSA-65/87 publisher signature verification, constant-pool & manifest secret scanning | `compiler/artifact`, `proxy/artifacts`, `proxy/lifecycle` |
| Policy reload races & insecure admin API | Immutable `Snapshot` swap via `atomic.Pointer`, pre-activation self-tests leaving v1 active on error, separate admin listener with constant-time token + permission checks | `proxy/lifecycle`, `proxy/listener` |
| Secret leakage in logs, health, & errors | Pre-serialization redaction of tokens/cookies/keys/JWTs/bodies, salted subject pseudonymization, non-secret boolean readiness reports | `stdlib/core`, `runtime/telemetry`, `proxy/observability`, `proxy/response` |
| Backend response abuse | Hop-by-hop/server header stripping, bounded response body size limits, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` | `proxy/response` |

## Residual Risk & Operator Responsibilities

1. Operators must bind `--admin-listen` exclusively to private/loopback/mTLS management networks and supply high-entropy `ELEN_ADMIN_TOKEN` values.
2. Multi-replica deployments requiring cross-node replay guarantees must configure `--replay-dir` on POSIX-locked shared storage or a replicated atomic backend; single-node in-memory replay is intended strictly for single-instance/dev use.
3. TLS private keys and IdP secrets remain external to `.elrp` artifacts and must be injected via runtime secrets management.
