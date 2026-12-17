# Elenktis Production Operations Runbook

## 1. Health Probes & Load Balancer Configuration

Configure ingress/Kubernetes probes exclusively against the isolated admin/ops port (`--admin-listen`):

- **Liveness**: `GET http://<admin>:9090/livez` (expect HTTP `200`, `{"status":"ok"}`).
- **Readiness**: `GET http://<admin>:9090/readyz` (expect HTTP `200`). Returns HTTP `503` automatically if:
  - No verified policy snapshot is loaded (`policy_loaded: false`).
  - Proxy is draining during `SIGTERM` shutdown (`draining: true`).
  - Shared `replay_store` or another registered dependency fails health check.
- Zero internal hostnames, stack traces, or secrets appear in health payloads.

## 2. Metrics & Recommended Alerts

Scrape Prometheus metrics from `GET http://<admin>:9090/metrics`:

- **Admission & Availability**: Alert if `rate(elenktis_proxy_rejections_total{category="availability"}[5m]) > 0` or `elenktis_proxy_requests_in_flight` nears configured `limits.max_concurrent_requests`.
- **Security Signals**:
  - `elenktis_proxy_signature_failures_total`: Spike indicates tampered requests, clock skew, or broken clients.
  - `elenktis_proxy_replay_detections_total`: Indicates nonce reuse/replay attacks.
  - `elenktis_proxy_auth_failures_total`: Failed JWT/mTLS/PoP verification spikes.
  - `elenktis_proxy_rate_limit_events_total`: Client IP/subject abuse or misconfigured RPM quota.
- **Latency & Egress**: Monitor `elenktis_proxy_route_duration_ms_bucket`, `elenktis_proxy_upstream_duration_ms_bucket`, and `elenktis_proxy_backend_pool_utilization_pct`.
- **Hook Sandbox Health**: Watch `elenktis_proxy_hook_fuel_total`, `elenktis_proxy_hook_memory_max_bytes`, and `rejections{category="sandbox"}`.
- **Policy Lifecycle**: Alert immediately on `increase(elenktis_proxy_policy_reload_failure_total[5m]) > 0`.

## 3. Tracing & Structured Audit Logs

- Inbound W3C `traceparent` headers are validated and assigned a proxy child span (`trace_id` + `span_id`), then forwarded upstream. Malformed headers are discarded and replaced safely.
- Structured JSON logs emit to `stderr` with pre-serialization redaction of bearer tokens, cookies, signatures, private keys, JWTs, URL userinfo, and bodies.

## 4. Zero-Downtime Policy Activation & Rollback

### Atomic Policy Activation

```bash
curl -fsS -X POST \
  -H "Authorization: Bearer ${ELEN_ADMIN_TOKEN}" \
  -H "Content-Type: application/octet-stream" \
  --data-binary @candidate-v2.elrp \
  https://admin.internal:9090/admin/policy/activate
```

- Verifies `.elrp` SHA-512 digest, publisher ML-DSA-65 signature, schema validity, backend destinations, and hook sandbox capabilities **before** swapping.
- If candidate verification fails, HTTP `422` is returned and the active v1 snapshot remains completely undisturbed.

### Immediate Rollback

```bash
curl -fsS -X POST \
  -H "Authorization: Bearer ${ELEN_ADMIN_TOKEN}" \
  https://admin.internal:9090/admin/policy/rollback
```

Restores the last-known-good snapshot atomically within microseconds and records an audited rollback event.

## 5. Graceful Shutdown

Send `SIGTERM` / `SIGINT`. The proxy immediately flips `/readyz` to `503` (`draining: true`), stops admitting new connections, waits up to `DrainTimeout` (default `5s`) for in-flight requests to complete, cancels overdue contexts, and closes pooled backend connections.
