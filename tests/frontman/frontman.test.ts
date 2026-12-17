/// <reference types="node" />
import test from "node:test";
import assert from "node:assert/strict";
import { verify, createPublicKey } from "node:crypto";

import {
  FrontmanError,
  PUBLIC_MANIFEST_SCHEMA_VERSION,
  SIGNATURE_PROFILE_TAG,
  WebCryptoSessionSigner,
  assertPublicManifest,
  createFrontman,
  type PublicManifest,
  mlKem768Decapsulate,
  mlKem768Encapsulate,
  mlKem768Keygen,
  registerSessionKey,
  signRfc9421Request,
  verifyMlDsaSignature,
} from "../../frontman/typescript/index.ts";
import { generateFrontmanSource } from "../../frontman/generator/codegen.ts";
import { ACCOUNT_PROXY_MANIFEST, createAccountProxyClient } from "../../frontman/examples/account-proxy-client.ts";

test("rejects private manifest containing server-only fields", () => {
  assert.throws(
    () =>
      assertPublicManifest({
        schema_version: PUBLIC_MANIFEST_SCHEMA_VERSION,
        module: "bad",
        backends: [{ origin: "https://internal" }],
        routes: [],
      }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_MANIFEST_UNSAFE",
  );
});

test("rejects classical quantum-unsafe signing algorithms", async () => {
  for (const unsafeAlg of ["ecdsa-p256-sha256", "ed25519", "rsa-pss-sha256"]) {
    await assert.rejects(
      () => WebCryptoSessionSigner.generate("bad-alg", unsafeAlg as never),
      (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_QUANTUM_UNSAFE_ALG",
    );
  }
});

test("ML-KEM-768 key encapsulation produces identical shared secrets", () => {
  const { publicKey, secretKey } = mlKem768Keygen();
  assert.equal(publicKey.length, 1184);
  assert.equal(secretKey.length, 2400);

  const { cipherText, sharedSecret } = mlKem768Encapsulate(publicKey);
  assert.equal(cipherText.length, 1088);
  assert.equal(sharedSecret.length, 32);

  const decapsulated = mlKem768Decapsulate(cipherText, secretKey);
  assert.deepEqual(decapsulated, sharedSecret);
});

test("WebCryptoSessionSigner creates ML-DSA-65/87 keys, signs challenge & RFC 9421 request with SHA-512", async () => {
  assert.equal(SIGNATURE_PROFILE_TAG, "elenktis-rfc9421-pq-v1");

  for (const [alg, expectedSpkiLen, expectedSigLen] of [
    ["ml-dsa-65", 1974, 3309],
    ["ml-dsa-87", 2614, 4627],
  ] as const) {
    const signer = await WebCryptoSessionSigner.generate(`pq-${alg}`, alg);
    const spki = await signer.exportPublicKeySpki();
    assert.equal(spki.length, expectedSpkiLen);

    let registeredBody: Record<string, unknown> | undefined;
    await registerSessionKey("https://edge.test/register", "sess-tok", "chal-abc", signer, async (_url, init) => {
      registeredBody = JSON.parse(String(init?.body));
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });
    assert.equal(registeredBody?.key_id, `pq-${alg}`);
    assert.equal(registeredBody?.alg, alg);

    const bodyBytes = new TextEncoder().encode(JSON.stringify({ name: "Grace" }));
    const signed = await signRfc9421Request({
      method: "POST",
      url: "https://edge.test/v1/profile",
      routeId: "account.update_profile.v1",
      headers: { Authorization: "Bearer sess-tok" },
      bodyBytes,
      signer,
    });

    assert.equal(signed.headers["X-Elenktis-Request-Id"], "account.update_profile.v1");
    assert.ok(signed.headers["X-Elenktis-Nonce"].length >= 16);
    assert.match(signed.headers["Content-Digest"], /^sha-512=:[A-Za-z0-9+/=]+:$/);
    assert.match(signed.headers["Signature-Input"], /^sig1=\("@method" "@authority" "@target-uri"/);
    assert.match(signed.headers["Signature"], /^sig1=:[A-Za-z0-9+/=]+:$/);
    assert.ok(Object.isFrozen(signed.headers));

    const sigB64 = signed.headers["Signature"].slice("sig1=:".length, -1);
    const sigBytes = Buffer.from(sigB64, "base64");
    assert.equal(sigBytes.length, expectedSigLen);

    const msgBytes = Buffer.from(signed.signatureBase, "utf8");
    assert.equal(verifyMlDsaSignature(alg, sigBytes, msgBytes, signer.publicKey), true);

    // Cross-verify SPKI DER against host OpenSSL when ML-DSA SPKI is supported (e.g. Bun / OpenSSL 3.5+).
    try {
      const pubKeyObj = createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" });
      assert.equal(verify(null, msgBytes, pubKeyObj, sigBytes), true);
    } catch (err) {
      if (!(err instanceof Error) || !/unsupported|unknown|unrecognized/i.test(err.message)) {
        throw err;
      }
    }
  }
});

test("pre-flight schema & predicate validation rejects invalid requests before network fetch", async () => {
  const signer = await WebCryptoSessionSigner.generate("k1", "ml-dsa-65");
  let fetchCount = 0;
  const client = createAccountProxyClient({
    baseUrl: "https://edge.test",
    signer,
    getAuthToken: () => "sess-1",
    fetch: async () => {
      fetchCount++;
      return new Response("{}", { status: 200 });
    },
  });

  await assert.rejects(
    () => client.updateProfile({ body: { name: "" } }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_VALIDATION_FAILED",
  );
  await assert.rejects(
    () => client.updateProfile({ body: { name: "Ada", extra_unknown: 123 } as never }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_VALIDATION_FAILED",
  );
  assert.equal(fetchCount, 0);
});

test("supports AbortSignal cancellation, timeouts, and deterministic codegen", async () => {
  const signer = await WebCryptoSessionSigner.generate("k2", "ml-dsa-65");
  const client = createFrontman({
    baseUrl: "https://edge.test",
    manifest: ACCOUNT_PROXY_MANIFEST,
    signer,
    getAuthToken: () => "sess-tok",
    fetch: async (_url, init) =>
      new Promise((_, reject) => {
        if (init?.signal?.aborted) {
          reject(new Error("aborted"));
          return;
        }
        init?.signal?.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
      }),
  });

  const preAborted = new AbortController();
  preAborted.abort();
  await assert.rejects(
    () => client.callRoute("account.update_profile.v1", { body: { name: "Ada" } }, { signal: preAborted.signal }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_ABORTED",
  );

  const inFlight = new AbortController();
  setTimeout(() => inFlight.abort(), 15);
  await assert.rejects(() =>
    client.callRoute("account.update_profile.v1", { body: { name: "Ada" } }, { signal: inFlight.signal }),
  );

  await assert.rejects(() =>
    client.callRoute("account.update_profile.v1", { body: { name: "Ada" } }, { timeoutMs: 20 }),
  );

  const g1 = generateFrontmanSource(ACCOUNT_PROXY_MANIFEST);
  const g2 = generateFrontmanSource(ACCOUNT_PROXY_MANIFEST);
  assert.equal(g1, g2);
  assert.match(g1, /export function createAccountProxyClient/);
  assert.match(g1, /updateProfile:/);
});

test("enforces strict pre-flight bounds on body-less routes, integer widths, and non-optional nulls", async () => {
  const signer = await WebCryptoSessionSigner.generate("k3", "ml-dsa-65");
  const strictManifest: PublicManifest = {
    schema_version: PUBLIC_MANIFEST_SCHEMA_VERSION,
    module: "strict_check",
    routes: [
      {
        proxy: "Edge",
        name: "Ping",
        id: "ping.v1",
        method: "POST",
        path: "/v1/ping",
        canonical_path: "/v1/ping",
        authentication: "none",
        signature: "disabled",
        unknown_fields: "reject",
        duplicate_fields: "reject",
      },
      {
        proxy: "Edge",
        name: "StrictTyped",
        id: "typed.v1",
        method: "POST",
        path: "/v1/typed",
        canonical_path: "/v1/typed",
        content_type: "application/json",
        authentication: "none",
        signature: "disabled",
        unknown_fields: "reject",
        duplicate_fields: "reject",
        body: [
          { name: "small", type: "U8", required: true },
        ],
      },
    ],
  };

  let hits = 0;
  const client = createFrontman({
    baseUrl: "https://edge.test",
    manifest: strictManifest,
    signer,
    fetch: async () => {
      hits++;
      return new Response("{}", { status: 200 });
    },
  });

  // Unexpected body on body-less route rejected.
  await assert.rejects(
    () => client.callRoute("ping.v1", { body: { extra: 1 } }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_VALIDATION_FAILED",
  );

  // Unexpected query param on query-less route rejected.
  await assert.rejects(
    () => client.callRoute("ping.v1", { query: { admin: "true" } }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_VALIDATION_FAILED",
  );

  // U8 integer bit-width overflow rejected.
  await assert.rejects(
    () => client.callRoute("typed.v1", { body: { small: 300 } }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_VALIDATION_FAILED",
  );

  // Null on non-optional field rejected.
  await assert.rejects(
    () => client.callRoute("typed.v1", { body: { small: null } }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_VALIDATION_FAILED",
  );

  assert.equal(hits, 0);
});
