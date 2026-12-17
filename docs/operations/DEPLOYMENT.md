# Elenktis Request Proxy Production Deployment Guide

## 1. Architecture & Network Topology

Elenktis Request Proxy separates public ingress traffic from backend egress and administrative control planes:

1. **Untrusted Edge / Browser Clients**: Use Frontman TypeScript SDK (`@elenktis/frontman`) over HTTPS/TLS 1.3 (with hybrid post-quantum `X25519MLKEM768`). Frontman is treated purely as an untrusted helper; every signature, schema rule, auth token, and authorization expression is re-verified server-side.
2. **Public RP Listener (`--listen`, `--tls-cert`, `--tls-key`)**: Enforces TLS 1.3 with `X25519MLKEM768` hybrid key exchange and serves **only** compiled routes from the verified `.elrp` blueprint. Unknown routes, admin paths, metrics, and health endpoints fail closed on the public listener.
3. **Isolated Admin & Operations Listener (`--admin-listen`, `AdminTLSConfig`)**: Bound strictly to a private management interface/VPC CIDR. Serves:
   - `GET /livez` & `GET /healthz`: Runtime process health (reveals zero internal hosts/secrets).
   - `GET /readyz`: Fail-closed `503` until a verified policy snapshot is active and critical dependencies (e.g., `replay_store`) pass health checks; switches immediately to `503` on drain.
   - `GET /metrics`: Prometheus v0.0.4 text or JSON summary metrics.
   - `GET /admin/policy/status`, `POST /admin/policy/activate`, `POST /admin/policy/rollback`: Protected by constant-time bearer authentication (`ELEN_ADMIN_TOKEN` / `AdminAuthenticator`) and role/permission enforcement (`role="admin"` + `policy:activate` / `policy:rollback`).
4. **Shared Replay Protection Store (`--replay-dir` or central HTTP/KV backend)**: Multi-replica deployments must configure shared atomic replay storage (`replay.DistributedStore`) so nonces consumed on replica A are rejected with `409 ELEN_PROXY_REPLAY_DETECTED` on replica B. Outages fail closed with `503 ELEN_PROXY_UNAVAILABLE`.
5. **Static Pinned Backends**: Backends are statically declared in `.elen` source with DNS pinning and private-CIDR SSRF guards (`proxy/backend`).

## 2. Production Startup Checklist

1. Build verified `.elrp` bundle: `elen proxy build -o account-proxy.elrp ./proxy`
2. Configure environment & credentials securely (never embed private keys in source or `.elrp`):
   - `ELEN_ADMIN_TOKEN`: High-entropy operator token (minimum 32 random bytes).
   - `ELEN_SUBJECT_SALT`: Unique per-environment random salt for SHA-512 subject pseudonymization in logs.
   - Public TLS certificate/key pair (`--tls-cert`, `--tls-key`).
   - Publisher ML-DSA-65 public key for candidate `.elrp` verification (`PublisherPubKey`).
   - Shared replay directory on POSIX-locked shared storage (`--replay-dir`) or remote atomic HTTP/KV store (`replay.HTTPBackend`).
3. Start listener with isolated admin plane:
   ```bash
   elen proxy run \
     --listen 0.0.0.0:8443 \
     --tls-cert /etc/elenktis/tls.crt \
     --tls-key /etc/elenktis/tls.key \
     --admin-listen 127.0.0.1:9090 \
     --replay-dir /var/lib/elenktis/replay \
     account-proxy.elrp
   ```

## 3. Key Rotation Strategy

- **Session Keys (Frontman PQ Signer)**: Short TTL (`MaxAgeNs` + clock skew); issue fresh ML-DSA-65 / ML-DSA-87 device keys via SPKI registration challenge. Both old and new key IDs (`kid`) remain resolvable during overlap windows via `authentication.Authenticator`.
- **Publisher Signing Keys**: Rotate ML-DSA-65 CI signing keys by distributing the new `PublisherPubKey` before deprecating the previous CI key.
- **Admin Tokens**: Rotate `ELEN_ADMIN_TOKEN` via orchestrator secret update followed by clean `SIGTERM` graceful drain.
