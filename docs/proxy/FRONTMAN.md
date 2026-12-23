# Frontman TypeScript SDK Guide

The Frontman SDK (`frontman/typescript/`) ensures every client action produces a **deterministic, canonical, schema-validated, and post-quantum signed HTTP request** while keeping private backend internals off client devices.

---

## 1. Generating a Typed Frontman Client

Always generate client wrappers from a compiled `.elrp` bundle rather than calling raw `fetch()`:

```bash
elen proxy client-gen dist/edge.elrp --out src/api/client.ts --sdk-import ./frontman/index.ts
```

Or invoke the TypeScript generator directly (`frontman/generator/codegen.ts`):
- `generateFrontmanSource(publicManifest, { sdkImportPath })`

Generated clients embed only the stripped `PUBLIC_MANIFEST` (no `backends`, `listen`, `use_backend`, `hooks`, `forward_to`, or `authorize` fields) and delegate every route method to `FrontmanClient.callRoute`.

---

## 2. Creating and Using a Client

```ts
import {
  WebCryptoSessionSigner,
  createFrontman,
  registerSessionKey,
} from "./frontman/index.ts";

const signer = await WebCryptoSessionSigner.generate("sess-key-1", "ml-dsa-65");
await registerSessionKey("https://edge.example/session/register", sessionToken, challenge, signer);

const client = createFrontman({
  baseUrl: "https://edge.example",
  manifest: PUBLIC_MANIFEST,
  signer,
  getAuthToken: () => sessionToken,
  onKeyRotationRequired: async () => rotateSigner(),
  retryPolicy: { maxRetries: 2, baseDelayMs: 150, maxDelayMs: 2000 },
  defaultTimeoutMs: 10_000,
});

const res = await client.callRoute("orders.create.v1", {
  params: { order_id: "ord-42" },
  query: { dry_run: false },
  body: { amount: 500 },
});
```

### SSE Streaming
```ts
for await (const ev of client.streamRoute("events.feed.v1", { query: { topic: "orders" } })) {
  console.log(ev.event, ev.data);
}
```

---

## 3. Deterministic Serialization & Malformed-Input Blocking

Every call runs pre-flight checks **before `fetch()` is invoked**:

- **Manifest safety (`assertPublicManifest`)**: refuses any manifest containing server-only keys (`backends`, `listen`, `use_backend`, `hooks`, `forward_to`, `authorize`) or mismatched `schema_version`.
- **Canonical URL (`buildCanonicalTarget`)**: builds path from compiled `segments`, blocks `.` / `..` / CR / LF / NUL path params, and sorts query parameter keys in code-unit order.
- **Canonical JSON (`canonicalJSONStringify`)**: recursively sorts object keys, omits `undefined` object entries, normalizes `-0` to `0`, and rejects `NaN`, `Infinity`, `bigint`, functions, symbols, non-plain objects, and circular references.
- **Canonical headers (`canonicalizeAndSortHeaders`)**: rejects invalid RFC 9110 header names, CR/LF/NUL values, and duplicate case-insensitive header keys; Title-Cases and sorts headers deterministically before freezing.
- **Schema & `where` validation (`validateRouteInput`)**: enforces required fields, strict integer bit widths (`I8`..`I64`, `U8`..`U64`), `UUID`/`URL`/`IPAddress`/`Timestamp`/`Duration`/`Bytes` formats, non-optional `null` rejection, unexpected body/query rejection, and pure `where` predicates (`evalPredicate`).

---

## 4. Cryptography & RFC 9421 Signing

- **Allowed signing algorithms:** `ml-dsa-65` and `ml-dsa-87` only (classical ECDSA/Ed25519/RSA algorithms are rejected with `ELEN_FRONTMAN_QUANTUM_UNSAFE_ALG`).
- **Profile tag:** `elenktis-rfc9421-pq-v1`.
- **Covered components:** `@method`, `@authority`, `@target-uri`, `x-elenktis-request-id`, `x-elenktis-nonce` (fresh random 16-byte nonce per attempt), plus `content-type` and SHA-512 `content-digest` when a body is present.
- **Key encapsulation helpers:** `mlKem768Keygen()`, `mlKem768Encapsulate(pub)`, `mlKem768Decapsulate(ct, sk)`.
- **Persistent signer storage:** `EncryptedSignerVault` with `MemoryKeyStore` or `createIndexedDBStore(...)`.

---

## 5. Exported API Summary (`frontman/typescript/index.ts`)

- **Client:** `FrontmanClient`, `createFrontman`
- **Manifest & validation:** `assertPublicManifest`, `buildCanonicalTarget`, `validateRouteInput`, `evalPredicate`, `PUBLIC_MANIFEST_SCHEMA_VERSION`
- **Canonicalization:** `canonicalJSONStringify`, `canonicalHeaderName`, `canonicalizeAndSortHeaders`
- **Signing & crypto:** `WebCryptoSessionSigner`, `registerSessionKey`, `signRfc9421Request`, `encodeMlDsaPublicKeySpki`, `verifyMlDsaSignature`, `mlKem768Keygen`, `mlKem768Encapsulate`, `mlKem768Decapsulate`, `randomNonceBase64Url`, `sha512DigestHeader`, `toBase64Std`, `toBase64Url`, `SIGNATURE_PROFILE_TAG`
- **Storage:** `EncryptedSignerVault`, `MemoryKeyStore`, `createIndexedDBStore`
- **Errors:** `FrontmanError`, `redactErrorMessage`
