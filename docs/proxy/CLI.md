# Elenktis CLI Reference (`elen`)

Pass `--json` to any command for structured JSON output. Exit codes: `0` (OK), `1` (error), `2` (usage error).

---

## 1. Core Language & Project Commands

| Command | Purpose |
| :--- | :--- |
| `elen init <project>` | Initialize a new Elenktis project. |
| `elen check [path]` | Lex, parse, resolve, type-check, and ownership-check `.elen` sources. |
| `elen build [path] [-o out]` | Compile source into verified `.elbc` (or `.elrp` for proxy projects). |
| `elen run [path]` | Execute a compiled Elenktis program in the bounded VM. |
| `elen test [path] [--filter pat]` | Run unit and conformance tests. |
| `elen fmt [--check] [path]` | Format `.elen` files canonically (or verify formatting). |
| `elen lint [--strict] [path]` | Run static analysis and security lint checks. |
| `elen doc [path] [-o dir]` | Generate module documentation. |
| `elen package build [path]` | Build a content-addressed `.elpkg` archive. |
| `elen package verify <pkg>` | Verify package checksums and lockfile. |
| `elen version` / `elen help` | Print version metadata or CLI usage. |

---

## 2. Request Proxy Commands (`elen proxy ...`)

| Subcommand | Purpose |
| :--- | :--- |
| `proxy init --template <rest\|grpc\|websocket\|tunnel> --out <dir>` | Scaffold a starter `.elen` proxy configuration. |
| `proxy validate [path]` | Compile and validate proxy declarations and security invariants. |
| `proxy lint <file.elen\|artifact.elrp>` | Run policy lint checks (`plaintext-backend`, `wildcard-cors`, etc.). |
| `proxy doctor <file.elen\|artifact.elrp>` | Run health and policy diagnostics on a proxy artifact. |
| `proxy build [path] [-o out.elrp] [--manifest out.manifest.json]` | Compile to verified `.elrp` bundle and stripped public manifest. |
| `proxy inspect <artifact.elrp>` | Display artifact metadata, digest, and route blueprints. |
| `proxy diff <old.elrp> <new.elrp>` | Show added, removed, and changed routes/auth/signatures/origins. |
| `proxy client-gen <artifact.elrp> [--out client.ts] [--sdk-import path]` | Generate a typed Frontman TypeScript client wrapper. |
| `proxy openapi export <file> [--out openapi.json]` | Export proxy routes as OpenAPI 3.1 JSON. |
| `proxy openapi import <openapi.json> [--out proxy.elen]` | Convert an OpenAPI spec into starter `.elen` declarations. |
| `proxy run <file.elen\|artifact.elrp> [flags]` | Launch the Request Proxy server (TLS 1.3 + `X25519MLKEM768` by default). |
| `proxy state-server [--listen addr]` *(alias: `replay-server`)* | Run the shared replay, rate-limit, and session state server. |
| `proxy test [path]` | Run proxy blueprint and security tests. |
| `proxy shadow --admin <url> --token-env <ENV> --artifact <file.elrp>` | Upload a candidate `.elrp` bundle for shadow validation. |
| `proxy promote --admin <url> --token-env <ENV> --artifact <file.elrp>` | Atomically activate a new `.elrp` policy bundle. |
| `proxy rollback --admin <url> --token-env <ENV>` | Atomically roll back to the previous known-good `.elrp` bundle. |

---

## 3. Notable `elen proxy run` Flags & Environment Variables

| Flag | Env Var / Config Field | Purpose |
| :--- | :--- | :--- |
| `--listen <addr>` | — | Public listener address. |
| `--tls-cert`, `--tls-key` | — | TLS 1.3 certificate and key (required unless `--dev-http`). |
| `--dev` / `--dev-http` | — | Local development plaintext mode (loopback listeners only). |
| `--allow-insecure-public-http` | — | Explicit override permitting plaintext HTTP on non-loopback listener addresses. |
| `--allow-unsigned` | — | Explicit dev-only override allowing unsigned `.elrp` bundles (production requires `--publisher-key`). |
| `--allow-private-backends` | — | Allow dialing private/loopback backend IPs in tests/dev (independent of `InsecureAllowHTTP`). |
| `--config` / `--auth-config` | JSON file | Load `proxyRuntimeConfig` (JWT, PoP keys, CORS, breakers, adapters). |
| `--jwks-url <url>` | `ELEN_JWKS_URL` / `jwks_url` | Remote JWKS endpoint for live zero-downtime key rotation (`https://` required unless `--dev-http`). |
| `--jwks-refresh <dur>` | `jwks_refresh` | JWKS refresh interval (default `5m`). |
| `--publisher-key <b64>` | `publisher_public_key_b64` | ML-DSA-65 publisher public key for `.elrp` verification (required in production). |
| `--admin-listen`, `--admin-token` | `ELEN_ADMIN_TOKEN` | Isolated admin control listener & bearer auth. |
| `--admin-tls-cert`, `--admin-tls-key`, `--admin-client-ca` | `admin_*` | TLS / mTLS for the admin listener. |
| `--redis-url` | `ELEN_REDIS_URL` / `redis_url` | Shared Redis backend for cluster state. |
| `--replay-dir`, `--replay-url`, `--replay-token` | `ELEN_REPLAY_TOKEN` | Persistent or remote distributed replay store. |
| `--ratelimit-url`, `--ratelimit-token`, `--ratelimit-fail-open` | `ELEN_RATELIMIT_TOKEN` | Remote rate-limit backend. |
| `--session-url`, `--session-token` | `ELEN_SESSION_TOKEN` | Remote session backend. |
| `--trusted-proxies <cidrs>` | `trusted_proxies` | Comma-separated trusted proxy CIDRs for client IP extraction. |
| `--otlp-endpoint <url>` | `OTEL_EXPORTER_OTLP_ENDPOINT` | OpenTelemetry trace export endpoint. |
| `--subject-salt <salt>` | `ELEN_SUBJECT_SALT` | Salt for SHA-512 subject pseudonymization in logs. |

---

## 4. Tunnel Connector & Ephemeral CA

- `elen connector --edge <addr> --id <id>` — runs the outbound-only post-quantum reverse tunnel connector.
- `elen ca <init|issue> [flags]` — initializes an ephemeral mTLS CA and issues short-lived certificates.
