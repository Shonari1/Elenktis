/// <reference types="node" />
import test from "node:test";
import assert from "node:assert/strict";

import {
  EncryptedSignerVault,
  FrontmanError,
  MemoryKeyStore,
  PUBLIC_MANIFEST_SCHEMA_VERSION,
  WebCryptoSessionSigner,
  createFrontman,
  type PublicManifest,
  verifyMlDsaSignature,
} from "../../frontman/typescript/index.ts";

test("retries idempotent GET with fresh nonce on 503, skips POST retry, and rotates keys on 401", async () => {
  const s1 = await WebCryptoSessionSigner.generate("rot-1", "ml-dsa-65");
  const s2 = await WebCryptoSessionSigner.generate("rot-2", "ml-dsa-65");

  const manifest: PublicManifest = {
    schema_version: PUBLIC_MANIFEST_SCHEMA_VERSION,
    module: "retry_rot",
    routes: [
      {
        proxy: "Edge",
        name: "GetItem",
        id: "item.get.v1",
        method: "GET",
        path: "/v1/item",
        canonical_path: "/v1/item",
        authentication: "none",
        signature: "required",
        unknown_fields: "reject",
        duplicate_fields: "reject",
      },
      {
        proxy: "Edge",
        name: "PostItem",
        id: "item.post.v1",
        method: "POST",
        path: "/v1/item",
        canonical_path: "/v1/item",
        authentication: "none",
        signature: "required",
        unknown_fields: "reject",
        duplicate_fields: "reject",
      },
    ],
  };

  const nonces: string[] = [];
  const keyIds: string[] = [];
  let getCalls = 0;
  let postCalls = 0;
  let rotatedCalled = 0;

  const client = createFrontman({
    baseUrl: "https://edge.test",
    manifest,
    signer: s1,
    retryPolicy: { maxRetries: 2, baseDelayMs: 1, maxDelayMs: 5 },
    onKeyRotationRequired: () => {
      rotatedCalled++;
      return s2;
    },
    fetch: async (_url, init) => {
      const hdrs = (init?.headers ?? {}) as Record<string, string>;
      nonces.push(hdrs["X-Elenktis-Nonce"] ?? "");
      const sigIn = hdrs["Signature-Input"] ?? "";
      keyIds.push(sigIn.includes("rot-2") ? "rot-2" : "rot-1");
      if (init?.method === "GET") {
        getCalls++;
        if (getCalls === 1) return new Response("{}", { status: 503 });
        if (getCalls === 2) {
          return new Response(JSON.stringify({ code: "ELEN_PROXY_SIGNATURE_INVALID", message: "rotate" }), {
            status: 401,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      postCalls++;
      return new Response("{}", { status: 503 });
    },
  });

  const okRes = await client.callRoute<{ ok: boolean }>("item.get.v1");
  assert.equal(okRes.data.ok, true);
  assert.equal(getCalls, 3);
  assert.equal(rotatedCalled, 1);
  assert.equal(new Set(nonces).size, 3);
  assert.deepEqual(keyIds, ["rot-1", "rot-1", "rot-2"]);

  // Non-idempotent POST must not retry on 503 by default.
  await assert.rejects(
    () => client.callRoute("item.post.v1"),
    (err: unknown) => err instanceof FrontmanError && err.status === 503,
  );
  assert.equal(postCalls, 1);
});

test("streamRoute decodes SSE frames and EncryptedSignerVault wraps key non-extractably", async () => {
  const signer = await WebCryptoSessionSigner.generate("vault-k1", "ml-dsa-65");
  const rawStore = new MemoryKeyStore();
  const vault = new EncryptedSignerVault(rawStore);
  await vault.saveSigner("primary", signer);

  const stored = await rawStore.get<{ wrapKey: CryptoKey; ciphertextB64: string }>("primary");
  assert.ok(stored);
  assert.equal(stored.wrapKey.extractable, false);

  const restored = await vault.loadSigner("primary");
  assert.ok(restored);
  assert.equal(restored.keyId, "vault-k1");
  const msg = new TextEncoder().encode("sse-check");
  const sig = await restored.signMessage(msg);
  assert.equal(verifyMlDsaSignature("ml-dsa-65", sig, msg, restored.publicKey), true);

  const manifest: PublicManifest = {
    schema_version: PUBLIC_MANIFEST_SCHEMA_VERSION,
    module: "sse_mod",
    routes: [
      {
        proxy: "Edge",
        name: "Events",
        id: "events.stream.v1",
        method: "GET",
        path: "/v1/events",
        canonical_path: "/v1/events",
        authentication: "none",
        signature: "required",
        unknown_fields: "reject",
        duplicate_fields: "reject",
      },
    ],
  };

  const client = createFrontman({
    baseUrl: "https://edge.test",
    manifest,
    signer: restored,
    fetch: async (_url, init) => {
      assert.equal((init?.headers as Record<string, string>)["Accept"], "text/event-stream");
      const stream = new ReadableStream<Uint8Array>({
        start(ctrl) {
          ctrl.enqueue(new TextEncoder().encode(": ping\nevent: token\nid: 1\ndata: hel"));
          ctrl.enqueue(new TextEncoder().encode("lo\ndata: world\n\nretry: 1500\ndata: done\n\n"));
          ctrl.close();
        },
      });
      return new Response(stream, { status: 200, headers: { "Content-Type": "text/event-stream" } });
    },
  });

  const events = [];
  for await (const ev of client.streamRoute("events.stream.v1")) {
    events.push(ev);
  }
  assert.equal(events.length, 2);
  assert.deepEqual(events[0], { event: "token", id: "1", data: "hello\nworld" });
  assert.deepEqual(events[1], { retry: 1500, data: "done" });
});
