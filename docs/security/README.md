# Elenktis Security Model

Elenktis is built around **fail-closed defaults** across the language, compiler, Request Proxy runtime, and Frontman client SDK.

---

## 1. Post-Quantum Cryptography (Default)

- **Signatures:** FIPS 204 **ML-DSA-65** and **ML-DSA-87** (pure Go in `stdlib/crypto/mldsa*.go` and TypeScript in `frontman/typescript/webcrypto.ts`), plus `HMAC-SHA512` where symmetric secrets are configured. Classical ECDSA/Ed25519/RSA algorithms are rejected in Frontman and proxy auth/signature verification.
- **Key exchange:** **ML-KEM-768** (`stdlib/crypto`, `frontman/typescript`) and **TLS 1.3 with `X25519MLKEM768`** curve preference enabled by default on both server and client transports.
- **Digests & MACs:** **SHA-512**, **SHA3-256**, **SHA3-512**, and **HMAC-SHA512**; constant-time comparisons (`ConstantTimeEqual` / `hmac.Equal`).
- **Artifacts:** `.elrp` and `.elbc` carry SHA-512 digests and support ML-DSA-65 publisher signature verification before loading or live policy activation.

---

## 2. Transport, SSRF & Request Hardening

- **Pinned upstreams:** Every `backend`, `origin_pool`, and `mirror` origin is validated at compile time; non-loopback `http://` is rejected unless explicitly opted into with `insecure_allow_http = true`.
- **No blind redirects:** Upstream clients disable redirects by default (`allow_redirects = false`).
- **Private IP blocking:** `stdlib/network.IsRestrictedIP` and `SafeDialContext` block dialing private/metadata/loopback ranges unless explicitly enabled (`--allow-private-backends`).
- **DoH / DoT & CIDR pinning:** `SecureResolver` supports dual-stack DNS-over-HTTPS / DNS-over-TLS and `ResolvePinned` with CIDR matching.
- **SPKI pinning:** `TLSConfig.AddPinnedSPKISHA256` supports strict certificate public-key pinning.
- **HTTP smuggling & ambiguity defense:** Rejects malformed headers, CRLF/NUL characters, duplicate case-insensitive headers (client-side), duplicate single-value protocol headers (server-side), path traversal (`..`/`.`), unknown/duplicate JSON fields, and oversized payloads/depth.

---

## 3. Authentication, Signatures & Replay Protection

- **Auth modes:** `jwt`, `oidc`, `session`, `mtls`, `introspection`, `none`.
  - Rejects `alg=none` and enforces explicit `AllowedAlgs`.
  - Supports uppercase and lowercase `ML-DSA-65`/`ML-DSA-87` and `MLDSA65`/`MLDSA87` tokens.
  - Live **JWKS rotation** (`JWKSCache` / `--jwks-url`) keeps retired keys active during a configurable grace period for zero-downtime key rollover.
  - Cookie-authenticated state-changing requests enforce `Origin`/`Referer` CSRF verification.
- **RFC 9421 HTTP Message Signatures (`elenktis-rfc9421-pq-v1`):**
  - Covers `@method`, `@authority`, `@target-uri`, `x-elenktis-request-id`, `x-elenktis-nonce`, plus `content-type` and SHA-512 `content-digest` when a body is present.
  - Rejects duplicate single-value protocol headers and malformed parameter delimiters.
- **Replay protection:** Single-use nonce enforcement with bounded `max_age` and `clock_skew`; supports `distributed` (HTTP/Redis/POSIX-locked file) or `memory` stores and fails closed (`503`) on distributed store outages.

---

## 4. Sandboxing & Isolation

- **Default-deny VM capabilities:** `HookSandboxPolicy()` denies network, concurrency, testing, and raw CSPRNG access inside proxy hooks.
- **Fuel, memory, and wall-clock caps:** Every hook invocation is bounded by `HookSandboxQuotas()` (`50k` fuel, `2 MiB` heap, `50 ms` deadline).
- **Header & log redaction:** Credential headers are stripped before entering hooks; `StructuredLogger` and `observability` redact secrets and pseudonymize subject IDs with salted SHA-512.
- **Client/server separation:** `.elrp` stays strictly on proxy nodes; Frontman clients receive only stripped `.manifest.json` contracts and refuse manifests containing server-only fields.

See also [Deployment Guide](../operations/DEPLOYMENT.md), [Runbook](../operations/RUNBOOK.md), and [Security Review](../operations/SECURITY_REVIEW.md).
