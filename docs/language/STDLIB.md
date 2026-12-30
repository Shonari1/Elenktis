# Elenktis Standard Library & VM Capabilities

This document lists every **VM-registered capability** (callable directly from `.elen` bytecode via `import`) and every **Go standard library package API** under `stdlib/`.

---

## 1. Capability Policies (Default-Deny)

Capabilities are governed by `vm/capabilities/registry.go`:

- **`StandardPolicy()`** (CLI / application execution): allows explicit module prefixes `core.logging`, `core.result`, `core.collections`, `core.string`, `core.bytes`, `core.math`, `core.time`, `core.uuid`, `core.encoding`, `core.testing`, `core.concurrency`, `network.url`, `network.dns`, `network.tls`, `network.tcp`, `network.http`, `network.websocket`, `security.hash`, `security.signature`, `security.kem`, `security.random`, `security.message`, and `proxy` (no bare `core` wildcard prefix).
- **`HookSandboxPolicy()`** (proxy hooks): strict **exact-name allowlist** (zero namespace prefix wildcards) permitting only safe pure/logging/encoding functions from `core.logging`, `core.result`, `core.collections`, `core.string`, `core.bytes`, `core.math`, `core.time`, `core.uuid`, `core.encoding`, plus `proxy.allow` and `proxy.deny`. **No network, testing, concurrency, filesystem, or raw CSPRNG access** is granted inside hooks.

---

## 2. VM-Registered Capabilities (Callable from `.elen`)

### `core.logging`
- `core.logging.debug`, `info`, `warn`, `error` — structured, secret-redacted logging.

### `core.result`
- `core.result.ok(value)` — constructs `Ok(value)`.
- `core.result.err(err)` — constructs `Err(err)`.
- `core.result.error(message)` — constructs an `Error` value.

### `core.string`
- `core.string.len(s)` / `core.string.length(s)` — byte length.
- `core.string.rune_count(s)` — Unicode rune count.
- `core.string.validate_utf8(bytes)` — validates UTF-8 bytes into `String`.
- `core.string.format(tmpl, args...)` — formatted string substitution.
- `core.string.trim(s)` — trims leading/trailing whitespace.
- `core.string.contains(s, substr)` — substring test.
- `core.string.starts_with(s, prefix)` / `ends_with(s, suffix)` — prefix/suffix tests.
- `core.string.to_upper(s)` / `to_lower(s)` — case conversion.
- `core.string.split(s, sep)` — splits string into list.
- `core.string.substring(s, start, end)` — bounded slice.
- `core.string.chars(s)` — list of Unicode character strings.

### `core.bytes`
- `core.bytes.len(b)` / `core.bytes.length(b)` — byte length.
- `core.bytes.to_string(b)` — UTF-8 validated decode.
- `core.bytes.slice(b, start, end)` — bounds-checked slice.
- `core.bytes.concat(a, b)` — concatenates two byte slices.

### `core.math`
- `core.math.abs(v)` — checked integer absolute value.
- `core.math.min(a, b)` / `max(a, b)` — integer min/max.
- `core.math.clamp(v, lo, hi)` — clamps integer to `[lo, hi]`.

### `core.time`
- `core.time.now()` — current UTC `Timestamp`.
- `core.time.from_millis(ms)` / `from_seconds(sec)` — construct `Timestamp`.
- `core.time.duration_millis(d)` — duration in milliseconds.
- `core.time.parse_rfc3339(raw)` — parses RFC 3339 timestamp string.

### `core.uuid`
- `core.uuid.new_v4()` — random UUIDv4.
- `core.uuid.parse(raw)` — canonical UUID parser.

### `core.collections`
- `core.collections.set_new()` / `ordered_set_new()`
- `core.collections.set_from(list)` / `ordered_set_from(list)`
- `core.collections.map_new()` / `ordered_map_new()`

### `core.encoding`
- `core.encoding.hex_encode(bytes)` / `hex_decode(str)`
- `core.encoding.base64_encode(bytes)` / `base64_decode(str)`
- `core.encoding.json_encode(val)` — strict JSON encoder.
- `core.encoding.json_decode(raw)` — strict JSON decoder with depth/size limits.

### `core.testing`
- `core.testing.assert(cond, msg)` — fails test if false.
- `core.testing.assert_eq(a, b)` — asserts equality.
- `core.testing.fail(msg)` — unconditionally fails test.

### `core.concurrency`
- `core.concurrency.channel()` / `channel_buffered(capacity)`
- `core.concurrency.mutex(initial)` / `rwlock(initial)`
- `core.concurrency.task_group()` / `shared(value)`
- `core.concurrency.after(duration)` / `is_cancelled()`
- Async: `core.concurrency.sleep(duration)`, `select_recv(...)`, `select_timeout(...)`, `with_timeout(...)`

### `network.*`
- `network.url.parse(raw)`
- `network.dns.is_private(ip)`
- Async: `network.dns.lookup(host)`
- `network.tls.config()`
- `network.tcp.listen(addr)`
- Async: `network.tcp.connect(addr)`
- `network.http.client()` / `client_with_tls(tls_cfg)`
- Async: `network.http.get(client, url)`, `network.http.post(client, url, body)`
- Async: `network.websocket.connect(url)`, `network.websocket.connect_tls(url, tls_cfg)`

### `security.*`
- `security.hash.sha512(bytes)`, `sha3_256(bytes)`, `sha3_512(bytes)`, `hmac_sha512(key, data)`
- `security.signature.verify(pub, msg, sig)` — verifies SPKI-encoded ML-DSA keys or raw ML-DSA-65/ML-DSA-87 public keys.
- `security.signature.mldsa65_verify(pub, msg, sig)` / `mldsa87_verify(pub, msg, sig)`
- `security.kem.mlkem768_encapsulate(encap_key)`
- `security.random.bytes(n)`
- `security.message.constant_time_equal(a, b)`

### `proxy`
- `proxy.allow()` — permits request / response to continue.
- `proxy.deny(status, message)` — rejects request / response immediately with safe status and message.

---

## 3. Go `stdlib/` Package Reference

The Go packages under `stdlib/` power both VM host functions and the Request Proxy runtime:

| Package | Key Types & Functions |
| :--- | :--- |
| `stdlib/core` | `BoundedBuffer` (`NewBoundedBuffer`, `Write`, `ReadAtMost`, `Bytes`, `Len`, `Cap`), `BytesToString`, `BytesSlice`, `BytesConcat`, `RedactString`, `RedactFields`, `IsSensitiveKey`, `StructuredLogger`, `Min`, `Max`, `Abs`, `Clamp`, `ValidateUTF8`, `RuneCount`, `Chars`, `Substring`, `Format`, `Trim`, `Contains`, `StartsWith`, `EndsWith`, `Split`, `ToUpper`, `ToLower`, `Assert`, `AssertEq`, `NewUUIDv4`, `ParseUUID`. |
| `stdlib/collections` | Generic ordered helpers: `SetInsert`, `SetContains`, `SetRemove`, `MapGet`, `MapInsert`, `MapRemove` over `Pair[K, V]`. |
| `stdlib/crypto` | `SHA512`, `SHA3_256`, `SHA3_512`, `HMACSHA512`, `ConstantTimeEqual`, `RandomBytes`, `MLKEM768GenerateKey`, `MLKEM768Encapsulate`, `MLKEM768Decapsulate`, `MLDSA65GenerateKey`, `MLDSA65GenerateKeyFromSeed`, `MLDSA87GenerateKey`, `MLDSA65Sign`, `MLDSA87Sign`, `MLDSA65Verify`, `MLDSA87Verify`, `MLDSAVerify`, `MarshalMLDSAPublicKeySPKI`, `ParseMLDSAPublicKeySPKI`. |
| `stdlib/encoding` | `Base64Encode`, `Base64Decode`, `HexEncode`, `HexDecode`, `DefaultStrictJSONLimits`, `DecodeJSONStrict`, `EncodeJSONStrict`. |
| `stdlib/time` | `Now`, `DurationFromMillis`, `DurationFromSeconds`, `(Duration) Millis/String`, `FromMillis`, `FromSeconds`, `(Timestamp) UnixMillis/AddDuration/Diff/FormatRFC3339`, `ParseRFC3339`. |
| `stdlib/network` | **URL & DNS:** `ParseURL`, `DefaultConfig`, `IsRestrictedIP`, `Lookup`, `SafeDialContext`, `NewSecureResolver` (DoH/DoT dual-stack), `LookupIPs`.<br>**CIDR & pinning:** `NewCIDRMatcher`, `MatchIP`, `MatchString`, `MatchCIDR`, `ResolvePinned`.<br>**TLS:** `NewTLSConfig`, `AddRootCAPEM`, `AddRootCert`, `LoadClientCertPEM`, `AddPinnedSPKISHA256`, `EnablePQCurvePreferences` (`X25519MLKEM768`), `SetServerName`, `SetMinTLS13`, `GoTLSConfig`.<br>**TCP / UDP / Pool:** `ListenTCP`, `ConnectTCP`, `DialUDP`, `NewConnPool`.<br>**HTTP:** `NewHTTPClient`, `Get`, `Post`, `Put`, `Patch`, `Delete`, `Do`, `DoStream` (`ReadLine`, `Close`), `DoWithRetry` (jittered backoff + `Retry-After`), `PropagateTraceparent`, `CloseIdleConnections`.<br>**WebSocket:** `DialWS`, `AcceptWS`, `SendText`, `SendBinary`, `Ping`, `Recv`, `Close`. |
| `stdlib/filesystem` | Package documentation placeholder (no direct un-sandboxed filesystem access exposed to the VM). |
