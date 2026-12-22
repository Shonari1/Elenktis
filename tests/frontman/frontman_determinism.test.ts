/// <reference types="node" />
import test from "node:test";
import assert from "node:assert/strict";

import {
  FrontmanError,
  PUBLIC_MANIFEST_SCHEMA_VERSION,
  WebCryptoSessionSigner,
  canonicalJSONStringify,
  createFrontman,
  signRfc9421Request,
  type PublicManifest,
} from "../../frontman/typescript/index.ts";

const DEMO_MANIFEST: PublicManifest = {
  schema_version: PUBLIC_MANIFEST_SCHEMA_VERSION,
  module: "determinism_demo",
  routes: [
    {
      proxy: "Edge",
      name: "SubmitOrder",
      id: "orders.submit.v1",
      method: "POST",
      path: "/v1/orders/{order_id}",
      canonical_path: "/v1/orders/{order_id}",
      segments: [
        { kind: "literal", value: "v1" },
        { kind: "literal", value: "orders" },
        { kind: "param", value: "order_id" },
      ],
      content_type: "application/json",
      authentication: "none",
      signature: "required",
      unknown_fields: "reject",
      duplicate_fields: "reject",
      headers: [{ name: "X-Trace", type: "String", required: false }],
      query: [
        { name: "dry_run", type: "Bool", required: false },
        { name: "channel", type: "String", required: false },
      ],
      body: [
        { name: "amount", type: "I64", required: true },
        { name: "meta", type: "Map<String, String>", required: false },
        { name: "note", type: "String?", required: false },
        { name: "tags", type: "[String]", required: false },
      ],
    },
  ],
};

test("same logical button input emits byte-identical canonical URL, headers, body, and Content-Digest", async () => {
  const signer = await WebCryptoSessionSigner.generate("k-det-1", "ml-dsa-65");
  const captured: Array<{
    url: string;
    body: string;
    headerOrder: string[];
    headers: Record<string, string>;
  }> = [];

  const client = createFrontman({
    baseUrl: "https://edge.test",
    manifest: DEMO_MANIFEST,
    signer,
    fetch: async (url, init) => {
      const hdrs = (init?.headers ?? {}) as Record<string, string>;
      captured.push({
        url: String(url),
        body: new TextDecoder().decode(init?.body as Uint8Array),
        headerOrder: Object.keys(hdrs),
        headers: { ...hdrs },
      });
      return new Response("{}", { status: 200 });
    },
  });

  // First click: reverse object key insertion order, reverse query order, lowercase header name, undefined optional key.
  await client.callRoute("orders.submit.v1", {
    params: { order_id: "ord-42" },
    query: { dry_run: false, channel: "web" },
    headers: { "x-trace": "abc-1" },
    body: {
      tags: ["priority", "gift"],
      note: undefined,
      meta: { z: "last", a: "first" },
      amount: 500,
    },
  });

  // Second click: forward key insertion order, forward query order, Title-Case header name, omitted undefined key.
  await client.callRoute("orders.submit.v1", {
    params: { order_id: "ord-42" },
    query: { channel: "web", dry_run: false },
    headers: { "X-Trace": "abc-1" },
    body: {
      amount: 500,
      meta: { a: "first", z: "last" },
      tags: ["priority", "gift"],
    },
  });

  assert.equal(captured.length, 2);
  assert.equal(captured[0].url, captured[1].url);
  assert.equal(captured[0].url, "https://edge.test/v1/orders/ord-42?channel=web&dry_run=false");
  assert.equal(captured[0].body, captured[1].body);
  assert.equal(
    captured[0].body,
    '{"amount":500,"meta":{"a":"first","z":"last"},"tags":["priority","gift"]}',
  );
  assert.deepEqual(captured[0].headerOrder, captured[1].headerOrder);
  assert.equal(captured[0].headers["Content-Type"], captured[1].headers["Content-Type"]);
  assert.equal(captured[0].headers["Content-Digest"], captured[1].headers["Content-Digest"]);
  assert.equal(captured[0].headers["X-Trace"], "abc-1");
  assert.equal(captured[1].headers["X-Trace"], "abc-1");
  // Fresh random nonce ensures every request still has unique replay protection.
  assert.notEqual(captured[0].headers["X-Elenktis-Nonce"], captured[1].headers["X-Elenktis-Nonce"]);
});

test("deterministic signatureBase matches byte-for-byte with fixed nonce and timestamp", async () => {
  const signer = await WebCryptoSessionSigner.generate("k-det-2", "ml-dsa-65");
  const bodyA = new TextEncoder().encode(canonicalJSONStringify({ b: 2, a: { y: 1, x: -0 } }));
  const bodyB = new TextEncoder().encode(canonicalJSONStringify({ a: { x: 0, y: 1 }, b: 2 }));
  assert.deepEqual(bodyA, bodyB);

  const s1 = await signRfc9421Request({
    method: "POST",
    url: "https://edge.test/v1/orders/1?a=1&b=2",
    routeId: "orders.submit.v1",
    headers: { "x-custom": "ok", Authorization: "Bearer tok" },
    bodyBytes: bodyA,
    nonce: "fixed-nonce-123456",
    nowSeconds: 1700000000,
    signer,
  });
  const s2 = await signRfc9421Request({
    method: "POST",
    url: "https://edge.test/v1/orders/1?a=1&b=2",
    routeId: "orders.submit.v1",
    headers: { authorization: "Bearer tok", "X-Custom": "ok" },
    bodyBytes: bodyB,
    nonce: "fixed-nonce-123456",
    nowSeconds: 1700000000,
    signer,
  });

  assert.equal(s1.signatureBase, s2.signatureBase);
  assert.deepEqual(Object.keys(s1.headers), Object.keys(s2.headers));
  assert.equal(s1.headers["Content-Digest"], s2.headers["Content-Digest"]);
});

test("malformed headers, path traversal params, duplicate casing, and non-canonical JSON values are blocked", async () => {
  const signer = await WebCryptoSessionSigner.generate("k-det-3", "ml-dsa-65");
  let fetchHits = 0;
  const client = createFrontman({
    baseUrl: "https://edge.test",
    manifest: DEMO_MANIFEST,
    signer,
    fetch: async () => {
      fetchHits++;
      return new Response("{}", { status: 200 });
    },
  });

  // Duplicate case-insensitive header collision.
  await assert.rejects(
    () =>
      client.callRoute("orders.submit.v1", {
        params: { order_id: "1" },
        headers: { "x-trace": "a", "X-Trace": "b" },
        body: { amount: 1 },
      }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_VALIDATION_FAILED",
  );

  // CRLF injection attempt in header value.
  await assert.rejects(
    () =>
      client.callRoute("orders.submit.v1", {
        params: { order_id: "1" },
        headers: { "X-Trace": "ok\r\nX-Injected: evil" },
        body: { amount: 1 },
      }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_VALIDATION_FAILED",
  );

  // Invalid header name.
  await assert.rejects(
    () =>
      client.callRoute("orders.submit.v1", {
        params: { order_id: "1" },
        headers: { "Bad Header": "x" },
        body: { amount: 1 },
      }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_VALIDATION_FAILED",
  );

  // Path traversal parameter.
  await assert.rejects(
    () =>
      client.callRoute("orders.submit.v1", {
        params: { order_id: ".." },
        body: { amount: 1 },
      }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_VALIDATION_FAILED",
  );

  // Extra unknown body field.
  await assert.rejects(
    () =>
      client.callRoute("orders.submit.v1", {
        params: { order_id: "1" },
        body: { amount: 1, spoofed_role: "admin" },
      }),
    (err: unknown) => err instanceof FrontmanError && err.code === "ELEN_FRONTMAN_VALIDATION_FAILED",
  );

  assert.equal(fetchHits, 0);

  // Non-finite numbers and circular references rejected by canonicalJSONStringify.
  assert.throws(() => canonicalJSONStringify({ bad: Number.NaN }), FrontmanError);
  assert.throws(() => canonicalJSONStringify({ bad: Number.POSITIVE_INFINITY }), FrontmanError);
  const circ: Record<string, unknown> = {};
  circ.self = circ;
  assert.throws(() => canonicalJSONStringify(circ), FrontmanError);
});
